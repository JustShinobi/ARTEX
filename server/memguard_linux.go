//go:build linux

package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	envExecMaxRSSMB   = "ARTEX_EXEC_MAX_RSS_MB"
	envCgroupGuardPct = "ARTEX_CGROUP_GUARD_PCT"

	memGuardIdleInterval = 150 * time.Millisecond
	memGuardFastInterval = 40 * time.Millisecond
	memGuardLeafReapWait = 250 * time.Millisecond
	memGuardRepeatWindow = 1500 * time.Millisecond

	// Aggregate unprotected RSS floor for cgroup_pressure kills so pure page-cache
	// spikes never terminate tiny idle helper processes.
	memGuardMinPressureVictimBytes uint64 = 64 * 1024 * 1024

	// Upper RSS bounds on protected helper processes so a compromised/leaking
	// helper cannot evade containment indefinitely.
	memGuardMaxProtectedNodeRSSBytes      uint64 = 512 * 1024 * 1024
	memGuardMaxTotalProtectedNodeRSSBytes uint64 = 1024 * 1024 * 1024
	memGuardMaxCrashpadRSSBytes           uint64 = 32 * 1024 * 1024
	// Chromium spawns up to 2 crashpad helpers per browser (--monitor-self + --no-periodic-tasks).
	memGuardMaxCrashpadPerBrowser = 2
)

type managedBrowserEntry struct {
	pid       int
	token     uint64
	startTime uint64
	binDir    string
}

type managedInfraSnapshot struct {
	browsers       map[int]managedBrowserEntry
	activeStdioMCP int
}

var (
	managedInfraMu     sync.RWMutex
	managedBrowsers    = map[int]managedBrowserEntry{}
	managedBrowserSeq  atomic.Uint64
	managedStdioMCPCnt atomic.Int64
)

// registerManagedBrowserPID records the authoritative PID, unique token,
// startTime and binary directory of the server-owned SharedBrowser Chromium
// root process.
func registerManagedBrowserPID(pid int, binDir string) uint64 {
	if pid <= 1 {
		return 0
	}
	var startTime uint64
	if raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat")); err == nil {
		if _, _, _, _, st, ok := parseProcStat(string(raw)); ok {
			startTime = st
		}
	}
	tok := managedBrowserSeq.Add(1)
	managedInfraMu.Lock()
	managedBrowsers[pid] = managedBrowserEntry{
		pid:       pid,
		token:     tok,
		startTime: startTime,
		binDir:    filepath.Clean(binDir),
	}
	managedInfraMu.Unlock()
	return tok
}

// unregisterManagedBrowserPID removes a stopped SharedBrowser Chromium root PID
// only when the registration token matches (guarding against stale watch()
// goroutines racing with PID reuse after restart).
func unregisterManagedBrowserPID(pid int, token uint64) {
	if pid <= 1 {
		return
	}
	managedInfraMu.Lock()
	if cur, ok := managedBrowsers[pid]; ok && (token == 0 || cur.token == token) {
		delete(managedBrowsers, pid)
	}
	managedInfraMu.Unlock()
}

// adjustManagedStdioMCP tracks active server-managed stdio MCP clients.
func adjustManagedStdioMCP(delta int64) {
	for {
		cur := managedStdioMCPCnt.Load()
		next := cur + delta
		if next < 0 {
			next = 0
		}
		if managedStdioMCPCnt.CompareAndSwap(cur, next) {
			return
		}
	}
}

func snapshotManagedInfra() managedInfraSnapshot {
	managedInfraMu.RLock()
	browsers := make(map[int]managedBrowserEntry, len(managedBrowsers))
	for k, v := range managedBrowsers {
		browsers[k] = v
	}
	managedInfraMu.RUnlock()

	stdio := int(managedStdioMCPCnt.Load())
	if stdio < 0 {
		stdio = 0
	}
	return managedInfraSnapshot{
		browsers:       browsers,
		activeStdioMCP: stdio,
	}
}

// memGuardConfig holds the resolved memory guard thresholds.
type memGuardConfig struct {
	ExecMaxRSSBytes    uint64 // per unprotected executor process-group cap; 0 disables
	CgroupGuardPct     int    // non-reclaimable cgroup working set % cap (50..95); 0 disables
	CgroupEmergencyPct int    // last-resort % cap allowing protected renderer eviction
	CgroupMaxBytes     uint64 // container cgroup memory limit; 0 if unlimited/unavailable
}

func (c memGuardConfig) enabled() bool {
	return c.ExecMaxRSSBytes > 0 || (c.CgroupGuardPct > 0 && c.CgroupMaxBytes > 0)
}

func (c memGuardConfig) cgroupGuardBytes() uint64 {
	if c.CgroupGuardPct <= 0 || c.CgroupMaxBytes == 0 {
		return 0
	}
	return (c.CgroupMaxBytes * uint64(c.CgroupGuardPct)) / 100
}

func (c memGuardConfig) cgroupEmergencyBytes() uint64 {
	if c.CgroupEmergencyPct <= 0 || c.CgroupMaxBytes == 0 {
		return 0
	}
	return (c.CgroupMaxBytes * uint64(c.CgroupEmergencyPct)) / 100
}

func parseEnvPositiveInt(name string) int {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return 0
	}
	switch strings.ToLower(raw) {
	case "0", "false", "off", "no":
		return 0
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v <= 0 {
		return 0
	}
	return v
}

func memGuardConfigFromEnv(cgroupMaxBytes uint64) memGuardConfig {
	var cfg memGuardConfig
	cfg.CgroupMaxBytes = cgroupMaxBytes

	if mb := parseEnvPositiveInt(envExecMaxRSSMB); mb > 0 {
		if mb < 128 {
			mb = 128
		}
		cfg.ExecMaxRSSBytes = uint64(mb) * 1024 * 1024
	}

	if pct := parseEnvPositiveInt(envCgroupGuardPct); pct > 0 {
		if pct < 50 {
			pct = 50
		}
		if pct > 95 {
			pct = 95
		}
		cfg.CgroupGuardPct = pct
		emerg := pct + 10
		if emerg < 90 {
			emerg = 90
		}
		if emerg > 95 {
			emerg = 95
		}
		cfg.CgroupEmergencyPct = emerg
	}

	return cfg
}

// StartExecMemoryGuard starts a lightweight Linux cgroup + executor RSS guard
// that surgically terminates runaway unprivileged agent subprocesses (priv.UID)
// before the container cgroup v2 OOM killer (memory.oom.group=1) can kill PID 1.
func StartExecMemoryGuard(ctx context.Context, priv ExecPrivilege) {
	if !priv.Enabled || priv.UID == 0 {
		return
	}
	cgroupMax := readCgroupMemoryMax()
	cfg := memGuardConfigFromEnv(cgroupMax)
	if !cfg.enabled() {
		return
	}

	slog.Info("[memguard] executor memory guard active",
		"exec_uid", priv.UID,
		"exec_max_rss_mb", cfg.ExecMaxRSSBytes/(1024*1024),
		"cgroup_guard_pct", cfg.CgroupGuardPct,
		"cgroup_emergency_pct", cfg.CgroupEmergencyPct,
		"cgroup_max_mb", cfg.CgroupMaxBytes/(1024*1024),
	)

	go runExecMemoryGuard(ctx, priv, cfg)
}

type leafKillRecord struct {
	pid       int
	startTime uint64
	at        time.Time
}

type memGuardRuntimeState struct {
	recentLeafKills   map[int]leafKillRecord
	lastEmergencyKill leafKillRecord
}

func newMemGuardRuntimeState() *memGuardRuntimeState {
	return &memGuardRuntimeState{
		recentLeafKills: make(map[int]leafKillRecord),
	}
}

func runExecMemoryGuard(ctx context.Context, priv ExecPrivilege, cfg memGuardConfig) {
	selfPID := os.Getpid()
	selfPGID := syscall.Getpgrp()
	rt := newMemGuardRuntimeState()

	timer := time.NewTimer(memGuardIdleInterval)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			nextInterval := execMemGuardTick(priv, cfg, selfPID, selfPGID, rt, time.Now())
			timer.Reset(nextInterval)
		}
	}
}

func execMemGuardTick(
	priv ExecPrivilege,
	cfg memGuardConfig,
	selfPID, selfPGID int,
	rt *memGuardRuntimeState,
	now time.Time,
) time.Duration {
	// Prune stale leaf-kill markers.
	for pgid, rec := range rt.recentLeafKills {
		if now.Sub(rec.at) > memGuardRepeatWindow*4 {
			delete(rt.recentLeafKills, pgid)
		}
	}
	if rt.lastEmergencyKill.pid > 0 && now.Sub(rt.lastEmergencyKill.at) > memGuardRepeatWindow*4 {
		rt.lastEmergencyKill = leafKillRecord{}
	}

	var workingSet uint64
	hasCgroup := cfg.CgroupMaxBytes > 0
	if hasCgroup {
		workingSet = readCgroupWorkingSetBytes()
	}

	// Fast-path: when container non-reclaimable working set is comfortably below
	// both half the per-command RSS cap and 50% of the cgroup max, skip /proc
	// scanning entirely (~microsecond cost).
	needProcScan := !hasCgroup
	fastCadence := false
	if hasCgroup {
		scanThreshold := cfg.CgroupMaxBytes * 50 / 100
		if cfg.ExecMaxRSSBytes > 0 {
			halfExec := cfg.ExecMaxRSSBytes / 2
			if halfExec < scanThreshold {
				scanThreshold = halfExec
			}
		}
		if workingSet >= scanThreshold || (cfg.cgroupGuardBytes() > 0 && workingSet >= cfg.cgroupGuardBytes()) {
			needProcScan = true
		}
		// Only switch to 40ms cadence on cgroup pressure >= 65% (not on normal
		// baseline SharedBrowser + worker memory around ~800-1200 MiB).
		if workingSet >= cfg.CgroupMaxBytes*65/100 {
			fastCadence = true
		}
	}

	if needProcScan {
		infra := snapshotManagedInfra()
		procs := readMemProcTable(int(priv.UID), selfPID)
		action, elevated := selectMemGuardAction(procs, int(priv.UID), selfPID, selfPGID, cfg, workingSet, infra, rt, now)
		if elevated {
			fastCadence = true
		}
		if action.reason != "" {
			if executeMemGuardKill(action, int(priv.UID), selfPID, selfPGID, cfg, workingSet, infra) {
				recordMemGuardKill(rt, action, now)
			}
			fastCadence = true
		}
	}

	if fastCadence {
		return memGuardFastInterval
	}
	return memGuardIdleInterval
}

// recordMemGuardKill updates the reap-grace and repeat-escalation runtime state
// after a verified SIGKILL delivery. For every non-emergency action (including
// killAllTargets / pid==pgrp / Strike 2), recentLeafKills[action.pgid] is always
// recorded so the 250ms kernel mm_struct teardown window lets multi-bucket loops
// advance to buckets[1..] immediately and prevents Strike-2 -> Strike-1 regression.
func recordMemGuardKill(rt *memGuardRuntimeState, action memGuardAction, now time.Time) {
	if rt == nil || action.reason == "" {
		return
	}
	rec := leafKillRecord{
		pid:       action.pid,
		startTime: action.startTime,
		at:        now,
	}
	if action.reason == "cgroup_emergency" {
		rt.lastEmergencyKill = rec
		return
	}
	rt.recentLeafKills[action.pgid] = rec
}

type procTarget struct {
	pid       int
	startTime uint64
}

type memProc struct {
	pid       int
	ppid      int
	pgrp      int
	startTime uint64
	stat      string
	comm      string
	cmdline   string
	uids      []int
	rssBytes  uint64 // RssAnon + RssShmem (fallback VmRSS)
}

func (p memProc) isZombie() bool {
	return p.stat == "Z" || p.stat == "X"
}

// hasAllUID enforces that all 4 Linux credential fields (Real, Effective, Saved,
// FSUID) match uid strictly, preventing any signal against a root or hybrid
// privilege-transitioning process.
func (p memProc) hasAllUID(uid int) bool {
	if len(p.uids) < 4 {
		return false
	}
	for _, u := range p.uids[:4] {
		if u != uid {
			return false
		}
	}
	return true
}

type memGuardAction struct {
	reason         string // "exec_rss_limit", "cgroup_pressure", "cgroup_emergency"
	killPgrp       bool   // safe to send SIGKILL to -pgid
	killAllTargets bool   // kill every verified target in targets (Strike 2 / fork bomb / pgrp==selfPGID)
	allowProtected bool   // true only for cgroup_emergency
	pid            int
	startTime      uint64
	pgid           int
	comm           string
	procRSS        uint64
	groupRSS       uint64
	limitBytes     uint64
	targets        []procTarget
}

func isChromiumProcessComm(comm string) bool {
	switch comm {
	case "chrome", "chromium", "chromium-browse", "headless_shell", "chrome-headless", "chrome_crashpad":
		return true
	}
	return false
}

func hasPlaywrightMCPCmdline(cmdline string) bool {
	lower := strings.ToLower(cmdline)
	return strings.Contains(lower, "playwright") && strings.Contains(lower, "mcp")
}

func hasRegisteredBrowserPrefix(cmdline string, browsers map[int]managedBrowserEntry) bool {
	if cmdline == "" || len(browsers) == 0 {
		return false
	}
	for _, entry := range browsers {
		if entry.binDir == "" || entry.binDir == "." || entry.binDir == "/" {
			continue
		}
		prefix := entry.binDir + "/chrome_crashpad_handler"
		if cmdline == prefix || strings.HasPrefix(cmdline, prefix+" ") {
			return true
		}
	}
	return false
}

// classifyProtectedPIDs identifies server-owned infrastructure processes
// authoritatively without depending on /proc/<pid>/exe (which returns EACCES
// under K3s PodSecurity baseline without CAP_SYS_PTRACE) and without trusting
// spoofable double-forked ppid==selfPID children:
//   - SharedBrowser Chromium: rooted strictly at PIDs registered by
//     sharedBrowser.launch() with matching startTime; BFS propagates ONLY to
//     Chromium-family descendants (never python3/bash/arbitrary children).
//   - chrome_crashpad_handler: protected only when a managed browser is active,
//     ppid==selfPID, RSS <= 32 MiB, and cmdline begins with the registered
//     browser binary directory; never propagates BFS.
//   - playwright-mcp (node): bounded by activeStdioMCP count from connectMCP(),
//     requiring ppid==selfPID, pgrp==selfPGID, comm=="node", playwright+mcp
//     cmdline, RSS < 512 MiB, oldest startTime first; never propagates BFS.
func classifyProtectedPIDs(
	procs []memProc,
	execUID, selfPID, selfPGID int,
	infra managedInfraSnapshot,
) (protected map[int]bool, protectedRoots map[int]bool) {
	byPID := make(map[int]memProc, len(procs))
	children := make(map[int][]memProc, len(procs))
	for _, p := range procs {
		if p.pid <= 1 || p.pid == selfPID || p.isZombie() {
			continue
		}
		byPID[p.pid] = p
		children[p.ppid] = append(children[p.ppid], p)
	}

	protected = make(map[int]bool)
	protectedRoots = make(map[int]bool)

	// 1. Authoritative SharedBrowser roots and their Chromium-family descendants.
	var queue []int
	for _, entry := range infra.browsers {
		p, ok := byPID[entry.pid]
		if !ok || !p.hasAllUID(execUID) {
			continue
		}
		if entry.startTime != 0 && p.startTime != entry.startTime {
			continue
		}
		if !protected[p.pid] {
			protected[p.pid] = true
			protectedRoots[p.pid] = true
			queue = append(queue, p.pid)
		}
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, ch := range children[cur] {
			if protected[ch.pid] || !ch.hasAllUID(execUID) {
				continue
			}
			if !isChromiumProcessComm(ch.comm) {
				continue
			}
			protected[ch.pid] = true
			queue = append(queue, ch.pid)
		}
	}

	// 2. Managed Chromium crashpad helpers reparented to PID 1: strictly capped
	// at 2 helpers per active managed browser (oldest startTime >= minBrowserStart,
	// RSS <= 32 MiB, registered binDir prefix, no BFS propagation) to defeat
	// multi-process crashpad spoofing.
	if len(infra.browsers) > 0 {
		var minBrowserStart uint64
		for _, entry := range infra.browsers {
			if entry.startTime > 0 && (minBrowserStart == 0 || entry.startTime < minBrowserStart) {
				minBrowserStart = entry.startTime
			}
		}
		var cpCands []memProc
		for _, p := range procs {
			if p.pid <= 1 || p.pid == selfPID || p.isZombie() || protected[p.pid] {
				continue
			}
			if p.ppid == selfPID &&
				p.hasAllUID(execUID) &&
				p.comm == "chrome_crashpad" &&
				p.rssBytes <= memGuardMaxCrashpadRSSBytes &&
				(minBrowserStart == 0 || p.startTime == 0 || p.startTime >= minBrowserStart) &&
				hasRegisteredBrowserPrefix(p.cmdline, infra.browsers) {
				cpCands = append(cpCands, p)
			}
		}
		sort.Slice(cpCands, func(i, j int) bool {
			if cpCands[i].startTime != cpCands[j].startTime {
				return cpCands[i].startTime < cpCands[j].startTime
			}
			return cpCands[i].pid < cpCands[j].pid
		})
		cpLimit := len(infra.browsers) * memGuardMaxCrashpadPerBrowser
		if cpLimit > len(cpCands) {
			cpLimit = len(cpCands)
		}
		for i := 0; i < cpLimit; i++ {
			protected[cpCands[i].pid] = true
		}
	}

	// 3. Managed stdio playwright-mcp node processes (bounded count + global RSS cap, no BFS).
	if infra.activeStdioMCP > 0 {
		var mcpCands []memProc
		for _, p := range procs {
			if p.pid <= 1 || p.pid == selfPID || p.isZombie() || protected[p.pid] {
				continue
			}
			if p.ppid == selfPID &&
				p.pgrp == selfPGID &&
				p.hasAllUID(execUID) &&
				p.comm == "node" &&
				p.rssBytes < memGuardMaxProtectedNodeRSSBytes &&
				hasPlaywrightMCPCmdline(p.cmdline) {
				mcpCands = append(mcpCands, p)
			}
		}
		sort.Slice(mcpCands, func(i, j int) bool {
			if mcpCands[i].startTime != mcpCands[j].startTime {
				return mcpCands[i].startTime < mcpCands[j].startTime
			}
			return mcpCands[i].pid < mcpCands[j].pid
		})
		limit := infra.activeStdioMCP
		if limit > len(mcpCands) {
			limit = len(mcpCands)
		}
		var aggNodeRSS uint64
		for i := 0; i < limit; i++ {
			cand := mcpCands[i]
			if aggNodeRSS+cand.rssBytes > memGuardMaxTotalProtectedNodeRSSBytes {
				break
			}
			aggNodeRSS += cand.rssBytes
			protected[cand.pid] = true
			protectedRoots[cand.pid] = true
		}
	}

	return protected, protectedRoots
}

type pgrpBucket struct {
	pgid     int
	totalRSS uint64
	procs    []memProc
}

func selectMemGuardAction(
	procs []memProc,
	execUID, selfPID, selfPGID int,
	cfg memGuardConfig,
	workingSet uint64,
	infra managedInfraSnapshot,
	rt *memGuardRuntimeState,
	now time.Time,
) (action memGuardAction, elevated bool) {
	if rt == nil {
		rt = newMemGuardRuntimeState()
	}
	protected, protectedRoots := classifyProtectedPIDs(procs, execUID, selfPID, selfPGID, infra)

	bucketsByPGID := make(map[int]*pgrpBucket)
	var protectedCandidates []memProc

	for _, p := range procs {
		if p.pid <= 1 || p.pid == selfPID || p.isZombie() || !p.hasAllUID(execUID) {
			continue
		}
		if protected[p.pid] {
			protectedCandidates = append(protectedCandidates, p)
			continue
		}
		b := bucketsByPGID[p.pgrp]
		if b == nil {
			b = &pgrpBucket{pgid: p.pgrp}
			bucketsByPGID[p.pgrp] = b
		}
		b.totalRSS += p.rssBytes
		b.procs = append(b.procs, p)
	}

	buckets := make([]*pgrpBucket, 0, len(bucketsByPGID))
	var aggUnprotectedRSS uint64
	for _, b := range bucketsByPGID {
		sort.Slice(b.procs, func(i, j int) bool {
			if b.procs[i].rssBytes != b.procs[j].rssBytes {
				return b.procs[i].rssBytes > b.procs[j].rssBytes
			}
			return b.procs[i].pid > b.procs[j].pid
		})
		aggUnprotectedRSS += b.totalRSS
		buckets = append(buckets, b)
	}
	sort.Slice(buckets, func(i, j int) bool {
		if buckets[i].totalRSS != buckets[j].totalRSS {
			return buckets[i].totalRSS > buckets[j].totalRSS
		}
		return buckets[i].pgid > buckets[j].pgid
	})

	// Switch to fast 40ms cadence when any unprotected bucket reaches >= 75% of
	// the per-command RSS cap.
	if cfg.ExecMaxRSSBytes > 0 && len(buckets) > 0 && buckets[0].totalRSS >= cfg.ExecMaxRSSBytes*75/100 {
		elevated = true
	}

	anyUnprotectedReaping := false

	// 1. Per-process-group RSS cap for unprotected executor commands.
	// Iterate across buckets so a reaping buckets[0] never blinds the guard to
	// concurrent runaway workers in buckets[1..].
	if cfg.ExecMaxRSSBytes > 0 {
		for _, b := range buckets {
			if b.totalRSS <= cfg.ExecMaxRSSBytes {
				break
			}
			act, reaping := buildBucketKillAction("exec_rss_limit", b, cfg.ExecMaxRSSBytes, selfPGID, rt.recentLeafKills, now)
			if act.reason != "" {
				return act, true
			}
			if reaping {
				anyUnprotectedReaping = true
				elevated = true
			}
		}
	}

	// 2. Aggregate cgroup non-reclaimable working set pressure across all workers.
	// Uses aggregate unprotected RSS (preventing <64MiB setsid() PGID fragmentation
	// bypass) and always prioritizes unprotected buckets over protected infra.
	guardBytes := cfg.cgroupGuardBytes()
	emergBytes := cfg.cgroupEmergencyBytes()
	underEmergency := emergBytes > 0 && workingSet >= emergBytes
	if guardBytes > 0 && workingSet >= guardBytes && len(buckets) > 0 &&
		(aggUnprotectedRSS >= memGuardMinPressureVictimBytes || underEmergency) {
		for _, b := range buckets {
			act, reaping := buildBucketKillAction("cgroup_pressure", b, guardBytes, selfPGID, rt.recentLeafKills, now)
			if act.reason != "" {
				return act, true
			}
			if reaping {
				anyUnprotectedReaping = true
				elevated = true
			}
		}
	}

	// If an unprotected offender was just SIGKILLed (< 250ms) and is actively
	// being reaped by the kernel, wait for its pages to free instead of evicting
	// managed SharedBrowser/playwright-mcp processes.
	if anyUnprotectedReaping {
		return memGuardAction{}, true
	}

	// 3. Last-resort emergency protection: if non-reclaimable cgroup memory nears
	// OOM and no unprotected worker remains to evict, evict the single heaviest
	// non-root managed process (e.g. a leaked Chromium renderer) so PID 1 survives.
	if underEmergency && len(protectedCandidates) > 0 {
		// Dedicated reap grace for emergency kills (never pollutes recentLeafKills[selfPGID]).
		if rt.lastEmergencyKill.pid > 0 && now.Sub(rt.lastEmergencyKill.at) < memGuardLeafReapWait {
			for _, p := range protectedCandidates {
				if p.pid == rt.lastEmergencyKill.pid &&
					(rt.lastEmergencyKill.startTime == 0 || p.startTime == rt.lastEmergencyKill.startTime) {
					return memGuardAction{}, true
				}
			}
		}
		sort.Slice(protectedCandidates, func(i, j int) bool {
			// Evict non-root renderers before managed browser/MCP roots.
			iRoot := protectedRoots[protectedCandidates[i].pid]
			jRoot := protectedRoots[protectedCandidates[j].pid]
			if iRoot != jRoot {
				return !iRoot
			}
			if protectedCandidates[i].rssBytes != protectedCandidates[j].rssBytes {
				return protectedCandidates[i].rssBytes > protectedCandidates[j].rssBytes
			}
			return protectedCandidates[i].pid > protectedCandidates[j].pid
		})
		// Pick the first candidate >= 64 MiB (preferring non-root renderers over
		// roots without letting tiny <64 MiB helpers like crashpad/zygote mask a
		// leaking browser root). If none reaches 64 MiB under emergency pressure,
		// fall back to the single largest protected process (>0) so cgroup_emergency
		// never deadlocks into a PID 1 OOMKill.
		var victim memProc
		var found bool
		for _, cand := range protectedCandidates {
			if cand.rssBytes >= memGuardMinPressureVictimBytes {
				victim = cand
				found = true
				break
			}
		}
		if !found {
			for _, cand := range protectedCandidates {
				if cand.rssBytes > victim.rssBytes {
					victim = cand
					found = true
				}
			}
		}
		if found && victim.rssBytes > 0 {
			return memGuardAction{
				reason:         "cgroup_emergency",
				killPgrp:       false,
				killAllTargets: false,
				allowProtected: true,
				pid:            victim.pid,
				startTime:      victim.startTime,
				pgid:           victim.pgrp,
				comm:           victim.comm,
				procRSS:        victim.rssBytes,
				groupRSS:       victim.rssBytes,
				limitBytes:     emergBytes,
				targets:        []procTarget{{pid: victim.pid, startTime: victim.startTime}},
			}, true
		}
	}

	return memGuardAction{}, elevated
}

func buildBucketKillAction(
	reason string,
	b *pgrpBucket,
	limitBytes uint64,
	selfPGID int,
	recentLeafKills map[int]leafKillRecord,
	now time.Time,
) (action memGuardAction, reaping bool) {
	heaviest := b.procs[0]
	targets := make([]procTarget, 0, len(b.procs))
	for _, p := range b.procs {
		targets = append(targets, procTarget{pid: p.pid, startTime: p.startTime})
	}

	// If we just SIGKILLed this exact leaf PID+startTime milliseconds ago, wait
	// briefly for kernel mm_struct teardown instead of prematurely killing its
	// parent bash shell.
	prev, hadPrev := recentLeafKills[b.pgid]
	if hadPrev &&
		prev.pid == heaviest.pid &&
		(prev.startTime == 0 || prev.startTime == heaviest.startTime) &&
		now.Sub(prev.at) < memGuardLeafReapWait {
		return memGuardAction{}, true
	}

	// Strike 1 (surgical leaf kill): when a single child process (e.g. python3)
	// dominates a shell process group (>= 50% of group RSS) and is not the
	// process-group leader (bash), kill only that child first so the parent bash
	// stays alive and returns exit code 137 cleanly to the LLM.
	recentlyLeafKilled := hadPrev && now.Sub(prev.at) < memGuardRepeatWindow
	surgicalLeaf := heaviest.pid != b.pgid &&
		heaviest.rssBytes*2 >= b.totalRSS &&
		!recentlyLeafKilled

	// Separate killPgrp from killAllTargets: when b.pgid == selfPGID (e.g.
	// execPython custom tools without Setpgid), never kill(-selfPGID), but still
	// batch-kill every verified target PID in the bucket on Strike 2 / fork bomb.
	killAllTargets := !surgicalLeaf
	killPgrp := killAllTargets && b.pgid > 1 && b.pgid != selfPGID

	if surgicalLeaf {
		targets = targets[:1]
	}

	return memGuardAction{
		reason:         reason,
		killPgrp:       killPgrp,
		killAllTargets: killAllTargets,
		allowProtected: false,
		pid:            heaviest.pid,
		startTime:      heaviest.startTime,
		pgid:           b.pgid,
		comm:           heaviest.comm,
		procRSS:        heaviest.rssBytes,
		groupRSS:       b.totalRSS,
		limitBytes:     limitBytes,
		targets:        targets,
	}, false
}

func executeMemGuardKill(
	action memGuardAction,
	execUID, selfPID, selfPGID int,
	cfg memGuardConfig,
	workingSet uint64,
	infra managedInfraSnapshot,
) bool {
	mode := "pid"
	if action.killPgrp {
		mode = "pgrp"
	} else if action.killAllTargets {
		mode = "batch_pid"
	}

	killedCount := 0
	var lastErr error

	if action.killPgrp && action.pgid > 1 && action.pgid != selfPGID {
		if pgrpExclusiveToUID(action.pgid, execUID, selfPID, selfPGID, infra) {
			if err := syscall.Kill(-action.pgid, syscall.SIGKILL); err == nil {
				killedCount++
			} else if !errors.Is(err, syscall.ESRCH) {
				lastErr = err
			}
		}
	}

	for _, target := range action.targets {
		sent, err := killVerifiedTarget(target, execUID, selfPID, action.allowProtected, infra)
		if sent {
			killedCount++
		} else if err != nil && !errors.Is(err, syscall.ESRCH) {
			lastErr = err
		}
	}

	if lastErr != nil {
		slog.Error("[memguard] failed to signal runaway executor process",
			"reason", action.reason,
			"mode", mode,
			"pid", action.pid,
			"pgid", action.pgid,
			"comm", action.comm,
			"err", lastErr,
		)
	}
	if killedCount == 0 {
		return false
	}

	slog.Warn("[memguard] killed runaway executor process",
		"reason", action.reason,
		"mode", mode,
		"killed_count", killedCount,
		"pid", action.pid,
		"pgid", action.pgid,
		"comm", action.comm,
		"proc_rss_mb", action.procRSS/(1024*1024),
		"pgid_rss_mb", action.groupRSS/(1024*1024),
		"limit_mb", action.limitBytes/(1024*1024),
		"cgroup_ws_mb", workingSet/(1024*1024),
		"cgroup_max_mb", cfg.CgroupMaxBytes/(1024*1024),
	)
	return true
}

// killVerifiedTarget delivers SIGKILL atomically using Linux pidfd_open +
// pidfd_send_signal after verifying startTime and all-4-UID equality while the
// pidfd holds a stable handle to the exact process instance.
func killVerifiedTarget(
	target procTarget,
	execUID, selfPID int,
	allowProtected bool,
	infra managedInfraSnapshot,
) (bool, error) {
	if target.pid <= 1 || target.pid == selfPID {
		return false, nil
	}
	if !allowProtected {
		if entry, ok := infra.browsers[target.pid]; ok && (entry.startTime == 0 || entry.startTime == target.startTime) {
			return false, nil
		}
	}

	pidfd, err := unix.PidfdOpen(target.pid, 0)
	if err != nil {
		if errors.Is(err, syscall.ESRCH) {
			return false, nil
		}
		if errors.Is(err, syscall.ENOSYS) {
			// Fallback for pre-5.3 kernels without pidfd_open.
			if !verifyTargetIdentity(target, execUID, selfPID) {
				return false, nil
			}
			if kerr := syscall.Kill(target.pid, syscall.SIGKILL); kerr != nil {
				if errors.Is(kerr, syscall.ESRCH) {
					return false, nil
				}
				return false, kerr
			}
			return true, nil
		}
		return false, err
	}
	defer unix.Close(pidfd)

	// Re-verify exact process identity (startTime + all-4-UIDs) after pidfd_open
	// to defeat pre-open PID reuse before sending SIGKILL on the stable fd.
	if !verifyTargetIdentity(target, execUID, selfPID) {
		return false, nil
	}

	if err := unix.PidfdSendSignal(pidfd, syscall.SIGKILL, nil, 0); err != nil {
		if errors.Is(err, syscall.ESRCH) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func verifyTargetIdentity(target procTarget, execUID, selfPID int) bool {
	if target.pid <= 1 || target.pid == selfPID {
		return false
	}
	pdir := filepath.Join("/proc", strconv.Itoa(target.pid))
	if target.startTime != 0 {
		statRaw, err := os.ReadFile(filepath.Join(pdir, "stat"))
		if err != nil {
			return false
		}
		_, state, _, _, startTime, ok := parseProcStat(string(statRaw))
		if !ok || state == "Z" || state == "X" || startTime != target.startTime {
			return false
		}
	}
	statusRaw, err := os.ReadFile(filepath.Join(pdir, "status"))
	if err != nil {
		return false
	}
	uids, _ := parseProcStatus(string(statusRaw))
	return (memProc{uids: uids}).hasAllUID(execUID)
}

func pgrpExclusiveToUID(pgid, execUID, selfPID, selfPGID int, infra managedInfraSnapshot) bool {
	procs := readMemProcTable(execUID, selfPID)
	protected, _ := classifyProtectedPIDs(procs, execUID, selfPID, selfPGID, infra)
	found := false
	for _, p := range procs {
		if p.pgrp != pgid || p.isZombie() {
			continue
		}
		if p.pid <= 1 || p.pid == selfPID || !p.hasAllUID(execUID) || protected[p.pid] {
			return false
		}
		found = true
	}
	return found
}

// readMemProcTable reads /proc once per tick, skipping /proc/<pid>/exe (which
// returns EACCES without CAP_SYS_PTRACE) and reading /proc/<pid>/cmdline only
// for direct children of selfPID owned by execUID.
func readMemProcTable(execUID, selfPID int) []memProc {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	out := make([]memProc, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		if len(name) == 0 || name[0] < '0' || name[0] > '9' {
			continue
		}
		pid, err := strconv.Atoi(name)
		if err != nil || pid <= 1 {
			continue
		}
		pdir := filepath.Join("/proc", name)
		statRaw, err := os.ReadFile(filepath.Join(pdir, "stat"))
		if err != nil {
			continue
		}
		comm, state, ppid, pgrp, startTime, ok := parseProcStat(string(statRaw))
		if !ok {
			continue
		}
		statusRaw, err := os.ReadFile(filepath.Join(pdir, "status"))
		if err != nil {
			continue
		}
		uids, rssBytes := parseProcStatus(string(statusRaw))
		mp := memProc{
			pid:       pid,
			ppid:      ppid,
			pgrp:      pgrp,
			startTime: startTime,
			stat:      state,
			comm:      comm,
			uids:      uids,
			rssBytes:  rssBytes,
		}
		if !mp.isZombie() && mp.ppid == selfPID && mp.hasAllUID(execUID) {
			if cmdlineRaw, err := os.ReadFile(filepath.Join(pdir, "cmdline")); err == nil {
				mp.cmdline = strings.TrimSpace(strings.ReplaceAll(string(cmdlineRaw), "\x00", " "))
			}
		}
		out = append(out, mp)
	}
	return out
}

func parseProcStat(raw string) (comm, state string, ppid, pgrp int, startTime uint64, ok bool) {
	lparen := strings.IndexByte(raw, '(')
	rparen := strings.LastIndexByte(raw, ')')
	if lparen < 0 || rparen <= lparen || rparen+2 >= len(raw) {
		return "", "", 0, 0, 0, false
	}
	comm = raw[lparen+1 : rparen]
	fields := strings.Fields(raw[rparen+2:])
	if len(fields) < 20 {
		return "", "", 0, 0, 0, false
	}
	ppid, err1 := strconv.Atoi(fields[1])
	pgrp, err2 := strconv.Atoi(fields[2])
	startTime, err3 := strconv.ParseUint(fields[19], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil {
		return "", "", 0, 0, 0, false
	}
	return comm, fields[0], ppid, pgrp, startTime, true
}

func parseProcStatus(raw string) (uids []int, rssBytes uint64) {
	var rssAnonKB, rssShmemKB, vmRSSKB uint64
	var sawAnon bool
	for _, line := range strings.Split(raw, "\n") {
		switch {
		case strings.HasPrefix(line, "Uid:"):
			for _, f := range strings.Fields(line[4:]) {
				if u, err := strconv.Atoi(f); err == nil {
					uids = append(uids, u)
				}
			}
		case strings.HasPrefix(line, "RssAnon:"):
			if v, ok := parseStatusKB(line[8:]); ok {
				rssAnonKB = v
				sawAnon = true
			}
		case strings.HasPrefix(line, "RssShmem:"):
			if v, ok := parseStatusKB(line[9:]); ok {
				rssShmemKB = v
			}
		case strings.HasPrefix(line, "VmRSS:"):
			if v, ok := parseStatusKB(line[6:]); ok {
				vmRSSKB = v
			}
		}
	}
	if sawAnon {
		return uids, (rssAnonKB + rssShmemKB) * 1024
	}
	return uids, vmRSSKB * 1024
}

func parseStatusKB(s string) (uint64, bool) {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return 0, false
	}
	v, err := strconv.ParseUint(fields[0], 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func readCgroupMemoryMax() uint64 {
	if raw, err := os.ReadFile("/sys/fs/cgroup/memory.max"); err == nil {
		return parseCgroupLimit(string(raw))
	}
	if raw, err := os.ReadFile("/sys/fs/cgroup/memory/memory.limit_in_bytes"); err == nil {
		return parseCgroupLimit(string(raw))
	}
	return 0
}

func parseCgroupLimit(raw string) uint64 {
	s := strings.TrimSpace(raw)
	if s == "" || s == "max" {
		return 0
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0
	}
	// cgroup v1 encodes "unlimited" near 2^63-4096 (~8 EiB).
	if v >= (1 << 50) {
		return 0
	}
	return v
}

func readCgroupWorkingSetBytes() uint64 {
	if curRaw, err := os.ReadFile("/sys/fs/cgroup/memory.current"); err == nil {
		cur, perr := strconv.ParseUint(strings.TrimSpace(string(curRaw)), 10, 64)
		if perr == nil {
			statRaw, _ := os.ReadFile("/sys/fs/cgroup/memory.stat")
			return parseCgroupWorkingSet(cur, string(statRaw))
		}
	}
	if curRaw, err := os.ReadFile("/sys/fs/cgroup/memory/memory.usage_in_bytes"); err == nil {
		cur, perr := strconv.ParseUint(strings.TrimSpace(string(curRaw)), 10, 64)
		if perr == nil {
			statRaw, _ := os.ReadFile("/sys/fs/cgroup/memory/memory.stat")
			return parseCgroupWorkingSet(cur, string(statRaw))
		}
	}
	return 0
}

// parseCgroupWorkingSet computes non-reclaimable cgroup memory from memory.stat
// (anon + shmem + kernel + unevictable + file_dirty + file_writeback) so clean
// file page-cache reads (e.g. scanning large firmware dumps) never trigger
// false-positive kills. Falls back to current - inactive_file if v2 keys are
// absent (cgroup v1).
func parseCgroupWorkingSet(current uint64, statRaw string) uint64 {
	var (
		anon, shmem, kernel, unevictable, fileDirty, fileWriteback uint64
		inactiveFile                                               uint64
		sawAnon, sawInactive                                       bool
	)
	for _, line := range strings.Split(statRaw, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		v, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "anon":
			anon = v
			sawAnon = true
		case "shmem":
			shmem = v
		case "kernel":
			kernel = v
		case "unevictable":
			unevictable = v
		case "file_dirty":
			fileDirty = v
		case "file_writeback":
			fileWriteback = v
		case "inactive_file", "total_inactive_file":
			inactiveFile = v
			sawInactive = true
		}
	}
	if sawAnon {
		nonReclaimable := anon + shmem + kernel + unevictable + fileDirty + fileWriteback
		if current > 0 && nonReclaimable > current {
			return current
		}
		return nonReclaimable
	}
	if sawInactive && current > inactiveFile {
		return current - inactiveFile
	}
	return current
}

// formatMemGuardSummary formats a compact human-readable description for tests/logs.
func formatMemGuardSummary(a memGuardAction) string {
	return fmt.Sprintf("%s pid=%d pgid=%d comm=%s killPgrp=%v killAll=%v rssMB=%d",
		a.reason, a.pid, a.pgid, a.comm, a.killPgrp, a.killAllTargets, a.procRSS/(1024*1024))
}
