//go:build linux

package server

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func execUIDs(u int) []int { return []int{u, u, u, u} }

func TestExecMemoryGuardConfigFromEnv(t *testing.T) {
	t.Setenv(envExecMaxRSSMB, "")
	t.Setenv(envCgroupGuardPct, "")
	cfg := memGuardConfigFromEnv(3584 * 1024 * 1024)
	if cfg.enabled() {
		t.Fatalf("expected guard disabled when env vars unset, got %+v", cfg)
	}

	t.Setenv(envExecMaxRSSMB, "1536")
	t.Setenv(envCgroupGuardPct, "80")
	cfg = memGuardConfigFromEnv(3584 * 1024 * 1024)
	if !cfg.enabled() {
		t.Fatalf("expected guard enabled")
	}
	if cfg.ExecMaxRSSBytes != 1536*1024*1024 {
		t.Fatalf("unexpected ExecMaxRSSBytes: %d", cfg.ExecMaxRSSBytes)
	}
	if cfg.CgroupGuardPct != 80 || cfg.CgroupEmergencyPct != 90 {
		t.Fatalf("unexpected pct thresholds: guard=%d emerg=%d", cfg.CgroupGuardPct, cfg.CgroupEmergencyPct)
	}

	// Bounds clamping.
	t.Setenv(envExecMaxRSSMB, "32")
	t.Setenv(envCgroupGuardPct, "99")
	cfg = memGuardConfigFromEnv(1024 * 1024 * 1024)
	if cfg.ExecMaxRSSBytes != 128*1024*1024 {
		t.Fatalf("expected min clamp 128 MiB, got %d", cfg.ExecMaxRSSBytes)
	}
	if cfg.CgroupGuardPct != 95 || cfg.CgroupEmergencyPct != 95 {
		t.Fatalf("expected max pct clamp 95, got guard=%d emerg=%d", cfg.CgroupGuardPct, cfg.CgroupEmergencyPct)
	}
}

func TestExecMemoryGuardCgroupWorkingSet(t *testing.T) {
	const mib = 1024 * 1024
	stat := "anon 262144000\nfile 2147483648\nkernel 31457280\nshmem 10485760\ninactive_file 1800000000\nactive_file 347483648\nfile_dirty 0\nfile_writeback 0\nunevictable 0\n"
	ws := parseCgroupWorkingSet(2451084800, stat)
	want := uint64(262144000 + 31457280 + 10485760)
	if ws != want {
		t.Fatalf("expected non-reclaimable working set %d, got %d", want, ws)
	}

	wsV1 := parseCgroupWorkingSet(3000*mib, "total_inactive_file 1073741824\n")
	if wsV1 != 3000*mib-1073741824 {
		t.Fatalf("unexpected v1 fallback working set: %d", wsV1)
	}

	if parseCgroupLimit("max\n") != 0 {
		t.Fatalf("expected 'max' cgroup limit to parse as 0")
	}
	if parseCgroupLimit("3758096384\n") != 3758096384 {
		t.Fatalf("expected 3584Mi limit parsed cleanly")
	}
}

func TestExecMemoryGuardHasAllUID(t *testing.T) {
	if !(memProc{uids: []int{10001, 10001, 10001, 10001}}).hasAllUID(10001) {
		t.Fatalf("expected all-10001 uids to match")
	}
	// Hybrid process retaining Saved/Real UID 0 must NEVER match.
	for _, bad := range [][]int{
		{0, 10001, 10001, 10001},
		{10001, 10001, 0, 10001},
		{10001, 10001, 10001},
		{},
	} {
		if (memProc{uids: bad}).hasAllUID(10001) {
			t.Fatalf("expected hybrid/incomplete uids %v NOT to match", bad)
		}
	}
}

func TestExecMemoryGuardSelectionAndSpoofResistance(t *testing.T) {
	const mib = 1024 * 1024
	const execUID = 10001
	const selfPID = 1
	const selfPGID = 1

	cfg := memGuardConfig{
		ExecMaxRSSBytes:    1536 * mib,
		CgroupGuardPct:     80,
		CgroupEmergencyPct: 90,
		CgroupMaxBytes:     3584 * mib,
	}
	infra := managedInfraSnapshot{
		browsers: map[int]managedBrowserEntry{
			10: {pid: 10, startTime: 1000, binDir: "/root/.cache/ms-playwright/chromium-1248/chrome-linux64"},
		},
		activeStdioMCP: 1,
	}
	now := time.Now()

	// 1. Real production layout (no /proc/<pid>/exe due to missing CAP_SYS_PTRACE):
	// Registered SharedBrowser (pid=10 + renderer pid=11) and playwright-mcp (pid=20,
	// ppid=1, pgrp=1) stay protected; runaway python3 (pid=201) gets surgical leaf kill.
	procs := []memProc{
		{pid: 10, ppid: 1, pgrp: 1, startTime: 1000, stat: "S", comm: "chrome", uids: execUIDs(execUID), rssBytes: 180 * mib},
		{pid: 11, ppid: 10, pgrp: 1, startTime: 1005, stat: "S", comm: "chrome", uids: execUIDs(execUID), rssBytes: 1600 * mib},
		{pid: 12, ppid: 1, pgrp: 13, startTime: 1006, stat: "S", comm: "chrome_crashpad", cmdline: "/root/.cache/ms-playwright/chromium-1248/chrome-linux64/chrome_crashpad_handler --monitor-self", uids: execUIDs(execUID), rssBytes: 4 * mib},
		{pid: 20, ppid: 1, pgrp: 1, startTime: 1010, stat: "S", comm: "node", cmdline: "node /usr/local/bin/playwright-mcp --browser chromium --cdp-endpoint ws://127.0.0.1:4444", uids: execUIDs(execUID), rssBytes: 90 * mib},
		{pid: 200, ppid: 1, pgrp: 200, startTime: 2000, stat: "S", comm: "bash", uids: execUIDs(execUID), rssBytes: 4 * mib},
		{pid: 201, ppid: 200, pgrp: 200, startTime: 2001, stat: "R", comm: "python3", uids: execUIDs(execUID), rssBytes: 1600 * mib},
	}
	rt := newMemGuardRuntimeState()
	act, elevated := selectMemGuardAction(procs, execUID, selfPID, selfPGID, cfg, 2100*mib, infra, rt, now)
	if !elevated || act.reason != "exec_rss_limit" || act.killPgrp || act.killAllTargets || act.pid != 201 || act.pgid != 200 {
		t.Fatalf("expected surgical leaf kill on python3 pid=201, got %s (elevated=%v)", formatMemGuardSummary(act), elevated)
	}

	// Verify playwright-mcp (pid=20) and SharedBrowser (10,11,12) are protected under baseline EACCES.
	prot, roots := classifyProtectedPIDs(procs, execUID, selfPID, selfPGID, infra)
	for _, wantPID := range []int{10, 11, 12, 20} {
		if !prot[wantPID] {
			t.Fatalf("expected managed pid=%d to be protected", wantPID)
		}
	}
	if !roots[10] || !roots[20] || roots[11] {
		t.Fatalf("unexpected protected roots: %+v", roots)
	}

	// 2a. Spoof vector 1: comm == "chrome_crashpad" with arbitrary path + child python3 must NOT be protected.
	spoofCrashpad := []memProc{
		{pid: 300, ppid: 1, pgrp: 300, startTime: 3000, stat: "S", comm: "chrome_crashpad", cmdline: "/tmp/chrome_crashpad_handler", uids: execUIDs(execUID), rssBytes: 10 * mib},
		{pid: 301, ppid: 300, pgrp: 300, startTime: 3001, stat: "R", comm: "python3", uids: execUIDs(execUID), rssBytes: 1700 * mib},
	}
	actSpoof1, _ := selectMemGuardAction(spoofCrashpad, execUID, selfPID, selfPGID, cfg, 2000*mib, infra, newMemGuardRuntimeState(), now)
	if actSpoof1.reason != "exec_rss_limit" || actSpoof1.pid != 301 {
		t.Fatalf("expected spoofed chrome_crashpad child pid=301 killed, got %s", formatMemGuardSummary(actSpoof1))
	}

	// 2b. Spoof vector 2: double-forked orphan Chromium (katana/bbot/playwright-cli) has ppid=1
	// but is NOT registered in infra.browsers -> must NOT be protected.
	orphanChrome := []memProc{
		{pid: 400, ppid: 1, pgrp: 400, startTime: 4000, stat: "R", comm: "chrome", cmdline: "/tmp/chrome", uids: execUIDs(execUID), rssBytes: 1700 * mib},
	}
	actSpoof2, _ := selectMemGuardAction(orphanChrome, execUID, selfPID, selfPGID, cfg, 2000*mib, infra, newMemGuardRuntimeState(), now)
	if actSpoof2.reason != "exec_rss_limit" || actSpoof2.pid != 400 {
		t.Fatalf("expected unregistered orphan chrome pid=400 killed, got %s", formatMemGuardSummary(actSpoof2))
	}

	// 2c. Spoof vector 3: node -- playwright mcp spawning a 1.7 GiB python3 child (even if node were protected,
	// BFS MUST NOT propagate to arbitrary children!).
	nodeSpawn := []memProc{
		{pid: 20, ppid: 1, pgrp: 1, startTime: 1010, stat: "S", comm: "node", cmdline: "node /usr/local/bin/playwright-mcp", uids: execUIDs(execUID), rssBytes: 80 * mib},
		{pid: 450, ppid: 20, pgrp: 450, startTime: 4500, stat: "R", comm: "python3", uids: execUIDs(execUID), rssBytes: 1700 * mib},
	}
	actSpoof3, _ := selectMemGuardAction(nodeSpawn, execUID, selfPID, selfPGID, cfg, 2000*mib, infra, newMemGuardRuntimeState(), now)
	if actSpoof3.reason != "exec_rss_limit" || actSpoof3.pid != 450 {
		t.Fatalf("expected child of node pid=450 NOT protected and killed, got %s", formatMemGuardSummary(actSpoof3))
	}

	// 2d. Spoof vector 4: double-forked node with pgrp != selfPGID or exceeding activeStdioMCP count is NOT protected.
	extraNode := []memProc{
		{pid: 20, ppid: 1, pgrp: 1, startTime: 1010, stat: "S", comm: "node", cmdline: "node /usr/local/bin/playwright-mcp", uids: execUIDs(execUID), rssBytes: 80 * mib},
		{pid: 460, ppid: 1, pgrp: 460, startTime: 4600, stat: "R", comm: "node", cmdline: "node -e '...' -- playwright mcp", uids: execUIDs(execUID), rssBytes: 1700 * mib},
	}
	actSpoof4, _ := selectMemGuardAction(extraNode, execUID, selfPID, selfPGID, cfg, 2000*mib, infra, newMemGuardRuntimeState(), now)
	if actSpoof4.reason != "exec_rss_limit" || actSpoof4.pid != 460 {
		t.Fatalf("expected spoofed extra node pid=460 killed, got %s", formatMemGuardSummary(actSpoof4))
	}
}

func TestExecMemoryGuardMultiBucketReapAndSetsidBypass(t *testing.T) {
	const mib = 1024 * 1024
	const execUID = 10001
	const selfPID = 1
	const selfPGID = 1

	cfg := memGuardConfig{
		ExecMaxRSSBytes:    1536 * mib,
		CgroupGuardPct:     80,
		CgroupEmergencyPct: 90,
		CgroupMaxBytes:     3584 * mib,
	}
	infra := managedInfraSnapshot{
		browsers: map[int]managedBrowserEntry{
			10: {pid: 10, startTime: 1000, binDir: "/root/.cache/ms-playwright/chromium-1248/chrome-linux64"},
		},
	}
	now := time.Now()

	// 1. Multi-bucket reap skip: buckets[0] (pgid=200, pid=201) is in its 250ms reap
	// grace window, so buckets[1] (pgid=210, pid=211) MUST still be killed immediately.
	twoRunaways := []memProc{
		{pid: 200, ppid: 1, pgrp: 200, startTime: 2000, stat: "S", comm: "bash", uids: execUIDs(execUID), rssBytes: 4 * mib},
		{pid: 201, ppid: 200, pgrp: 200, startTime: 2001, stat: "R", comm: "python3", uids: execUIDs(execUID), rssBytes: 1800 * mib},
		{pid: 210, ppid: 1, pgrp: 210, startTime: 2100, stat: "S", comm: "bash", uids: execUIDs(execUID), rssBytes: 4 * mib},
		{pid: 211, ppid: 210, pgrp: 210, startTime: 2101, stat: "R", comm: "python3", uids: execUIDs(execUID), rssBytes: 1650 * mib},
	}
	rt := newMemGuardRuntimeState()
	rt.recentLeafKills[200] = leafKillRecord{pid: 201, startTime: 2001, at: now.Add(-50 * time.Millisecond)}
	act, _ := selectMemGuardAction(twoRunaways, execUID, selfPID, selfPGID, cfg, 3460*mib, infra, rt, now)
	if act.reason != "exec_rss_limit" || act.pid != 211 || act.pgid != 210 {
		t.Fatalf("expected buckets[1] pid=211 killed while buckets[0] reaps, got %s", formatMemGuardSummary(act))
	}

	// 2. Fragmented setsid() bypass defense: 65 processes x 50 MiB (< 64 MiB each)
	// in distinct PGIDs totaling 3250 MiB MUST trigger cgroup_pressure against an
	// unprotected worker, NEVER falling through to kill SharedBrowser.
	frag := []memProc{
		{pid: 10, ppid: 1, pgrp: 1, startTime: 1000, stat: "S", comm: "chrome", uids: execUIDs(execUID), rssBytes: 150 * mib},
		{pid: 11, ppid: 10, pgrp: 1, startTime: 1005, stat: "S", comm: "chrome", uids: execUIDs(execUID), rssBytes: 200 * mib},
	}
	for i := 0; i < 65; i++ {
		p := 500 + i
		frag = append(frag, memProc{
			pid: p, ppid: 1, pgrp: p, startTime: uint64(5000 + i),
			stat: "R", comm: "python3", uids: execUIDs(execUID), rssBytes: 50 * mib,
		})
	}
	actFrag, _ := selectMemGuardAction(frag, execUID, selfPID, selfPGID, cfg, 3400*mib, infra, newMemGuardRuntimeState(), now)
	if actFrag.reason != "cgroup_pressure" || actFrag.allowProtected || actFrag.pid < 500 {
		t.Fatalf("expected cgroup_pressure kill on unprotected setsid worker, got %s", formatMemGuardSummary(actFrag))
	}

	// 3. Custom tool fork bomb sharing pgrp == selfPGID (1): must NEVER set killPgrp
	// (protects PID 1), but MUST set killAllTargets to batch-kill all bucket PIDs.
	customToolFork := []memProc{
		{pid: 601, ppid: 1, pgrp: 1, startTime: 6001, stat: "R", comm: "python3", uids: execUIDs(execUID), rssBytes: 600 * mib},
		{pid: 602, ppid: 601, pgrp: 1, startTime: 6002, stat: "R", comm: "python3", uids: execUIDs(execUID), rssBytes: 600 * mib},
		{pid: 603, ppid: 601, pgrp: 1, startTime: 6003, stat: "R", comm: "python3", uids: execUIDs(execUID), rssBytes: 600 * mib},
	}
	actCT, _ := selectMemGuardAction(customToolFork, execUID, selfPID, selfPGID, cfg, 2100*mib, infra, newMemGuardRuntimeState(), now)
	if actCT.reason != "exec_rss_limit" || actCT.killPgrp || !actCT.killAllTargets || len(actCT.targets) != 3 {
		t.Fatalf("expected killAllTargets without killPgrp for pgrp==selfPGID fork bomb, got %s (targets=%d)", formatMemGuardSummary(actCT), len(actCT.targets))
	}

	// 4. Emergency fallback: >= 90% with only managed browser evicts non-root renderer
	// first, and respects dedicated emergency reap grace without polluting recentLeafKills.
	onlyBrowser := []memProc{
		{pid: 10, ppid: 1, pgrp: 1, startTime: 1000, stat: "S", comm: "chrome", uids: execUIDs(execUID), rssBytes: 2500 * mib},
		{pid: 11, ppid: 10, pgrp: 1, startTime: 1005, stat: "S", comm: "chrome", uids: execUIDs(execUID), rssBytes: 700 * mib},
	}
	rtEmerg := newMemGuardRuntimeState()
	actEmerg, _ := selectMemGuardAction(onlyBrowser, execUID, selfPID, selfPGID, cfg, 3300*mib, infra, rtEmerg, now)
	if actEmerg.reason != "cgroup_emergency" || !actEmerg.allowProtected || actEmerg.pid != 11 {
		t.Fatalf("expected cgroup_emergency to evict non-root renderer pid=11 first, got %s", formatMemGuardSummary(actEmerg))
	}
	rtEmerg.lastEmergencyKill = leafKillRecord{pid: 11, startTime: 1005, at: now.Add(-50 * time.Millisecond)}
	actEmergReap, _ := selectMemGuardAction(onlyBrowser, execUID, selfPID, selfPGID, cfg, 3300*mib, infra, rtEmerg, now)
	if actEmergReap.reason != "" {
		t.Fatalf("expected emergency reap grace to wait before killing browser root, got %s", formatMemGuardSummary(actEmergReap))
	}

	// 5. Strike 2 escalation after reap window (>250ms) and on child respawn within 1.5s.
	strikeProcs := []memProc{
		{pid: 700, ppid: 1, pgrp: 700, startTime: 7000, stat: "S", comm: "bash", uids: execUIDs(execUID), rssBytes: 4 * mib},
		{pid: 701, ppid: 700, pgrp: 700, startTime: 7001, stat: "R", comm: "python3", uids: execUIDs(execUID), rssBytes: 1700 * mib},
	}
	rtStrike := newMemGuardRuntimeState()
	rtStrike.recentLeafKills[700] = leafKillRecord{pid: 701, startTime: 7001, at: now.Add(-300 * time.Millisecond)}
	actS2, _ := selectMemGuardAction(strikeProcs, execUID, selfPID, selfPGID, cfg, 2000*mib, infra, rtStrike, now)
	if actS2.reason != "exec_rss_limit" || !actS2.killPgrp || !actS2.killAllTargets || actS2.pgid != 700 {
		t.Fatalf("expected strike-2 killPgrp+killAllTargets after reap window, got %s", formatMemGuardSummary(actS2))
	}

	// 6. Normal baseline (SharedBrowser + normal 620 MiB hashcat < 75% of 1536 MiB): no action and elevated=false.
	normal := []memProc{
		{pid: 10, ppid: 1, pgrp: 1, startTime: 1000, stat: "S", comm: "chrome", uids: execUIDs(execUID), rssBytes: 250 * mib},
		{pid: 800, ppid: 1, pgrp: 800, startTime: 8000, stat: "S", comm: "bash", uids: execUIDs(execUID), rssBytes: 4 * mib},
		{pid: 801, ppid: 800, pgrp: 800, startTime: 8001, stat: "R", comm: "hashcat", uids: execUIDs(execUID), rssBytes: 620 * mib},
	}
	actNorm, elevNorm := selectMemGuardAction(normal, execUID, selfPID, selfPGID, cfg, 1100*mib, infra, newMemGuardRuntimeState(), now)
	if actNorm.reason != "" || elevNorm {
		t.Fatalf("expected no action and elevated=false under normal baseline, got %s elevated=%v", formatMemGuardSummary(actNorm), elevNorm)
	}

	// 7. Spoof swarm: 115 x 30 MiB chrome_crashpad with real binDir prefix -> at most 2 protected,
	// remaining 113 stay unprotected and get killed by cgroup_pressure (never blinding cgroup_emergency).
	cpBin := "/root/.cache/ms-playwright/chromium-1248/chrome-linux64/chrome_crashpad_handler --monitor-self"
	cpSwarm := []memProc{
		{pid: 10, ppid: 1, pgrp: 1, startTime: 1000, stat: "S", comm: "chrome", uids: execUIDs(execUID), rssBytes: 150 * mib},
	}
	for i := 0; i < 115; i++ {
		p := 1000 + i
		cpSwarm = append(cpSwarm, memProc{
			pid: p, ppid: 1, pgrp: p, startTime: uint64(2000 + i),
			stat: "R", comm: "chrome_crashpad", cmdline: cpBin,
			uids: execUIDs(execUID), rssBytes: 30 * mib,
		})
	}
	protSwarm, _ := classifyProtectedPIDs(cpSwarm, execUID, selfPID, selfPGID, infra)
	cpProtected := 0
	for i := 0; i < 115; i++ {
		if protSwarm[1000+i] {
			cpProtected++
		}
	}
	if cpProtected != memGuardMaxCrashpadPerBrowser {
		t.Fatalf("expected at most %d crashpad helpers protected, got %d", memGuardMaxCrashpadPerBrowser, cpProtected)
	}
	actSwarm, _ := selectMemGuardAction(cpSwarm, execUID, selfPID, selfPGID, cfg, 3450*mib, infra, newMemGuardRuntimeState(), now)
	if actSwarm.reason != "cgroup_pressure" || actSwarm.allowProtected || actSwarm.pid < 1002 {
		t.Fatalf("expected cgroup_pressure kill on unprotected spoofed crashpad, got %s", formatMemGuardSummary(actSwarm))
	}

	// 8. Legitimate cgroup_emergency with small non-root helpers (crashpad 4 MiB + zygote 30 MiB)
	// alongside leaking browser root (2500 MiB): must skip <64 MiB helpers and evict browser root.
	leakingRoot := []memProc{
		{pid: 10, ppid: 1, pgrp: 1, startTime: 1000, stat: "S", comm: "chrome", uids: execUIDs(execUID), rssBytes: 2500 * mib},
		{pid: 12, ppid: 1, pgrp: 13, startTime: 1002, stat: "S", comm: "chrome_crashpad", cmdline: cpBin, uids: execUIDs(execUID), rssBytes: 4 * mib},
		{pid: 14, ppid: 10, pgrp: 1, startTime: 1003, stat: "S", comm: "chrome", uids: execUIDs(execUID), rssBytes: 30 * mib},
	}
	actLeakRoot, _ := selectMemGuardAction(leakingRoot, execUID, selfPID, selfPGID, cfg, 3300*mib, infra, newMemGuardRuntimeState(), now)
	if actLeakRoot.reason != "cgroup_emergency" || actLeakRoot.pid != 10 {
		t.Fatalf("expected cgroup_emergency to skip <64 MiB helpers and evict leaking browser root pid=10, got %s", formatMemGuardSummary(actLeakRoot))
	}

	// 9. recordMemGuardKill after killAllTargets=true (GNU bash implicit exec: pid==pgrp in buckets[0])
	// MUST keep reaping state for 250ms so tick 2 immediately kills concurrent runaway buckets[1].
	implicitExec := []memProc{
		{pid: 900, ppid: 1, pgrp: 900, startTime: 9000, stat: "R", comm: "python3", uids: execUIDs(execUID), rssBytes: 1800 * mib},
		{pid: 910, ppid: 1, pgrp: 910, startTime: 9100, stat: "R", comm: "python3", uids: execUIDs(execUID), rssBytes: 1700 * mib},
	}
	rtImpl := newMemGuardRuntimeState()
	actImpl1, _ := selectMemGuardAction(implicitExec, execUID, selfPID, selfPGID, cfg, 3500*mib, infra, rtImpl, now)
	if actImpl1.reason != "exec_rss_limit" || !actImpl1.killAllTargets || actImpl1.pid != 900 {
		t.Fatalf("expected tick 1 killAllTargets on pid=900, got %s", formatMemGuardSummary(actImpl1))
	}
	recordMemGuardKill(rtImpl, actImpl1, now)
	actImpl2, _ := selectMemGuardAction(implicitExec, execUID, selfPID, selfPGID, cfg, 3500*mib, infra, rtImpl, now.Add(40*time.Millisecond))
	if actImpl2.reason != "exec_rss_limit" || actImpl2.pid != 910 || actImpl2.pgid != 910 {
		t.Fatalf("expected tick 2 to skip reaping pid=900 and immediately kill buckets[1] pid=910, got %s", formatMemGuardSummary(actImpl2))
	}

	// 10. Playwright MCP server matching scopes activeStdioMCP strictly to playwright-mcp.
	if !isPlaywrightMCPServer("npx", []string{"-y", "@playwright/mcp@latest", "--headless"}) {
		t.Fatalf("expected playwright-mcp command to match")
	}
	if isPlaywrightMCPServer("python3", []string{"-m", "custom_mcp_server"}) {
		t.Fatalf("expected non-playwright stdio MCP server NOT to match")
	}
}

func TestExecMemoryGuardParseSelfProc(t *testing.T) {
	pid := os.Getpid()
	statRaw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		t.Fatalf("read self stat: %v", err)
	}
	comm, state, _, pgrp, startTime, ok := parseProcStat(string(statRaw))
	if !ok || comm == "" || state == "" || pgrp <= 0 || startTime == 0 {
		t.Fatalf("failed parsing self /proc/stat: comm=%q state=%q pgrp=%d start=%d ok=%v", comm, state, pgrp, startTime, ok)
	}
	statusRaw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "status"))
	if err != nil {
		t.Fatalf("read self status: %v", err)
	}
	uids, rss := parseProcStatus(string(statusRaw))
	if len(uids) < 4 || rss == 0 {
		t.Fatalf("expected 4 uids and non-zero rss for self, got uids=%v rss=%d", uids, rss)
	}
}
