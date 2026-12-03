package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/remotecommand"
	k8sexec "k8s.io/client-go/util/exec"
)

// K8s sandbox backend environment contract.
//
// The runner selects this backend with ARTEX_RUNNER_BACKEND=k8s. The panel
// keeps using the existing runner HTTP API, so no panel change is required.
// The worker and proxy run as separate Pods in the same namespace as the
// panel: the worker NetworkPolicy allows egress only to the proxy Service and
// to the task's approved CIDRs, while domain targets go through the proxy's
// domain/CIDR allowlist.
const (
	EnvRunnerBackend = "ARTEX_RUNNER_BACKEND"
	BackendDocker    = "docker"
	BackendK8s       = "k8s"

	EnvK8sNamespace        = "ARTEX_K8S_NAMESPACE"
	EnvK8sWorkerImage      = "ARTEX_K8S_WORKER_IMAGE"
	EnvK8sProxyImage       = "ARTEX_K8S_PROXY_IMAGE"
	EnvK8sServiceAccount   = "ARTEX_K8S_SERVICE_ACCOUNT"
	EnvK8sImagePullSecret  = "ARTEX_K8S_IMAGE_PULL_SECRET"
	EnvK8sNodeName         = "ARTEX_K8S_NODE_NAME"
	EnvK8sWorkspacePVC     = "ARTEX_K8S_WORKSPACE_PVC"
	EnvK8sWorkspaceSubpath = "ARTEX_K8S_WORKSPACE_SUBPATH"
	EnvK8sProxyMode        = "ARTEX_K8S_PROXY_MODE"
	EnvK8sKubeconfig       = "ARTEX_K8S_KUBECONFIG"
	EnvK8sAuditLogPath     = "ARTEX_K8S_AUDIT_LOG_PATH"
	EnvK8sWifiConfigMap    = "ARTEX_K8S_WIFI_CONFIGMAP"
	EnvK8sWifiSecret       = "ARTEX_K8S_WIFI_SECRET"
	EnvK8sWifiNamespace    = "ARTEX_K8S_WIFI_NAMESPACE"
	EnvK8sWifiPodLabel     = "ARTEX_K8S_WIFI_POD_LABEL"
	EnvK8sWifiPort         = "ARTEX_K8S_WIFI_PORT"

	K8sProxyModeHybrid = "hybrid"
	K8sProxyModeProxy  = "proxy"
	K8sProxyModeDirect = "direct"

	DefaultK8sNamespace        = "k3s-prod-artex"
	DefaultK8sServiceAccount   = "default"
	DefaultK8sImagePullSecret  = "zot-pull"
	DefaultK8sWorkspacePVC     = "artex-data"
	DefaultK8sWorkspaceSubpath = "tasks"
	DefaultK8sProxyMode        = K8sProxyModeHybrid
	DefaultK8sAuditLogPath     = "/audit/egress.jsonl"
	DefaultK8sWifiConfigMap    = "artex-wifi-cli"
	DefaultK8sWifiSecret       = "artex-wifi-rpc-auth"
	DefaultK8sWifiNamespace    = "k3s-prod-artex-wifi"
	DefaultK8sWifiPodLabelKey  = "app.kubernetes.io/name"
	DefaultK8sWifiPodLabelVal  = "artex-wifi-sandbox"
	DefaultK8sWifiPort         = 8790
)

// K8sConfig configures the Kubernetes sandbox backend.
type K8sConfig struct {
	Namespace        string
	WorkerImage      string
	ProxyImage       string
	ServiceAccount   string
	ImagePullSecret  string
	NodeName         string
	WorkspacePVC     string
	WorkspaceSubpath string
	ProxyMode        string
	Kubeconfig       string
	AuditLogPath     string

	WifiConfigMap   string
	WifiSecret      string
	WifiNamespace   string
	WifiPodLabelKey string
	WifiPodLabelVal string
	WifiPort        int

	WorkerCPURequest    resource.Quantity
	WorkerCPULimit      resource.Quantity
	WorkerMemoryRequest resource.Quantity
	WorkerMemoryLimit   resource.Quantity
	ProxyCPURequest     resource.Quantity
	ProxyCPULimit       resource.Quantity
	ProxyMemoryRequest  resource.Quantity
	ProxyMemoryLimit    resource.Quantity
}

func (c K8sConfig) withDefaults() K8sConfig {
	if c.Namespace == "" {
		c.Namespace = DefaultK8sNamespace
	}
	if c.WorkerImage == "" {
		c.WorkerImage = DefaultWorkerImage
	}
	if c.ProxyImage == "" {
		c.ProxyImage = DefaultProxyImage
	}
	if c.ServiceAccount == "" {
		c.ServiceAccount = DefaultK8sServiceAccount
	}
	if c.ImagePullSecret == "" {
		c.ImagePullSecret = DefaultK8sImagePullSecret
	}
	if c.WorkspacePVC == "" {
		c.WorkspacePVC = DefaultK8sWorkspacePVC
	}
	if c.WorkspaceSubpath == "" {
		c.WorkspaceSubpath = DefaultK8sWorkspaceSubpath
	}
	if c.ProxyMode == "" {
		c.ProxyMode = DefaultK8sProxyMode
	}
	if c.AuditLogPath == "" {
		c.AuditLogPath = DefaultK8sAuditLogPath
	}
	if c.WifiConfigMap == "" {
		c.WifiConfigMap = DefaultK8sWifiConfigMap
	}
	if c.WifiSecret == "" {
		c.WifiSecret = DefaultK8sWifiSecret
	}
	if c.WifiNamespace == "" {
		c.WifiNamespace = DefaultK8sWifiNamespace
	}
	if c.WifiPodLabelKey == "" {
		c.WifiPodLabelKey = DefaultK8sWifiPodLabelKey
	}
	if c.WifiPodLabelVal == "" {
		c.WifiPodLabelVal = DefaultK8sWifiPodLabelVal
	}
	if c.WifiPort == 0 {
		c.WifiPort = DefaultK8sWifiPort
	}
	if c.WorkerCPURequest.IsZero() {
		c.WorkerCPURequest = resource.MustParse("100m")
	}
	if c.WorkerCPULimit.IsZero() {
		c.WorkerCPULimit = resource.MustParse("2")
	}
	if c.WorkerMemoryRequest.IsZero() {
		c.WorkerMemoryRequest = resource.MustParse("256Mi")
	}
	if c.WorkerMemoryLimit.IsZero() {
		c.WorkerMemoryLimit = resource.MustParse("2Gi")
	}
	if c.ProxyCPURequest.IsZero() {
		c.ProxyCPURequest = resource.MustParse("50m")
	}
	if c.ProxyCPULimit.IsZero() {
		c.ProxyCPULimit = resource.MustParse("500m")
	}
	if c.ProxyMemoryRequest.IsZero() {
		c.ProxyMemoryRequest = resource.MustParse("64Mi")
	}
	if c.ProxyMemoryLimit.IsZero() {
		c.ProxyMemoryLimit = resource.MustParse("256Mi")
	}
	return c
}

func (c K8sConfig) validate() error {
	switch c.ProxyMode {
	case K8sProxyModeHybrid, K8sProxyModeProxy, K8sProxyModeDirect:
	default:
		return fmt.Errorf("invalid %s=%q (want %q, %q or %q)", EnvK8sProxyMode, c.ProxyMode, K8sProxyModeHybrid, K8sProxyModeProxy, K8sProxyModeDirect)
	}
	if strings.Contains(c.WorkspaceSubpath, "..") || strings.HasPrefix(c.WorkspaceSubpath, "/") {
		return fmt.Errorf("invalid workspace subpath %q", c.WorkspaceSubpath)
	}
	if c.WifiPort <= 0 || c.WifiPort > 65535 {
		return fmt.Errorf("invalid %s=%d", EnvK8sWifiPort, c.WifiPort)
	}
	if strings.TrimSpace(c.WifiPodLabelKey) == "" || strings.TrimSpace(c.WifiPodLabelVal) == "" {
		return fmt.Errorf("invalid %s=%q", EnvK8sWifiPodLabel, c.WifiPodLabelKey+"="+c.WifiPodLabelVal)
	}
	return nil
}

// K8sConfigFromEnv reads the Kubernetes backend configuration.
func K8sConfigFromEnv() (K8sConfig, error) {
	wifiLabel := strings.TrimSpace(os.Getenv(EnvK8sWifiPodLabel))
	wifiLabelKey, wifiLabelVal := DefaultK8sWifiPodLabelKey, DefaultK8sWifiPodLabelVal
	if wifiLabel != "" {
		key, val, ok := strings.Cut(wifiLabel, "=")
		if !ok || strings.TrimSpace(key) == "" || strings.TrimSpace(val) == "" {
			return K8sConfig{}, fmt.Errorf("invalid %s=%q (want key=value)", EnvK8sWifiPodLabel, wifiLabel)
		}
		wifiLabelKey, wifiLabelVal = strings.TrimSpace(key), strings.TrimSpace(val)
	}
	wifiPort := DefaultK8sWifiPort
	if raw := strings.TrimSpace(os.Getenv(EnvK8sWifiPort)); raw != "" {
		port, err := strconv.Atoi(raw)
		if err != nil {
			return K8sConfig{}, fmt.Errorf("invalid %s=%q: %w", EnvK8sWifiPort, raw, err)
		}
		wifiPort = port
	}
	cfg := K8sConfig{
		Namespace:        strings.TrimSpace(os.Getenv(EnvK8sNamespace)),
		WorkerImage:      strings.TrimSpace(os.Getenv(EnvK8sWorkerImage)),
		ProxyImage:       strings.TrimSpace(os.Getenv(EnvK8sProxyImage)),
		ServiceAccount:   strings.TrimSpace(os.Getenv(EnvK8sServiceAccount)),
		ImagePullSecret:  strings.TrimSpace(os.Getenv(EnvK8sImagePullSecret)),
		NodeName:         strings.TrimSpace(os.Getenv(EnvK8sNodeName)),
		WorkspacePVC:     strings.TrimSpace(os.Getenv(EnvK8sWorkspacePVC)),
		WorkspaceSubpath: strings.TrimSpace(os.Getenv(EnvK8sWorkspaceSubpath)),
		ProxyMode:        strings.ToLower(strings.TrimSpace(os.Getenv(EnvK8sProxyMode))),
		Kubeconfig:       strings.TrimSpace(os.Getenv(EnvK8sKubeconfig)),
		AuditLogPath:     strings.TrimSpace(os.Getenv(EnvK8sAuditLogPath)),
		WifiConfigMap:    strings.TrimSpace(os.Getenv(EnvK8sWifiConfigMap)),
		WifiSecret:       strings.TrimSpace(os.Getenv(EnvK8sWifiSecret)),
		WifiNamespace:    strings.TrimSpace(os.Getenv(EnvK8sWifiNamespace)),
		WifiPodLabelKey:  wifiLabelKey,
		WifiPodLabelVal:  wifiLabelVal,
		WifiPort:         wifiPort,
	}
	cfg = cfg.withDefaults()
	if err := cfg.validate(); err != nil {
		return K8sConfig{}, err
	}
	return cfg, nil
}

var allowedCapabilities = map[string]struct{}{"wifi": {}}

func normalizeCapabilities(raw []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		c := strings.ToLower(strings.TrimSpace(item))
		if c == "" {
			continue
		}
		if _, ok := seen[c]; ok {
			continue
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

func validateCapabilities(caps []string) error {
	for _, c := range caps {
		if _, ok := allowedCapabilities[c]; !ok {
			return fmt.Errorf("unsupported sandbox capability %q", c)
		}
	}
	return nil
}

func hasCapability(caps []string, want string) bool {
	for _, c := range caps {
		if c == want {
			return true
		}
	}
	return false
}

type k8sTask struct {
	taskID       string
	scopeHash    string
	workerPod    string
	proxyPod     string
	proxyService string
	workerPolicy string
	// cleanupMu serializes creation, recovery on exec, and cleanup for this task.
	cleanupMu sync.Mutex
}

// K8sBackend implements Backend with one worker Pod and one egress-proxy Pod
// per task. The proxy is a separate Pod so the worker NetworkPolicy can allow
// egress only to the proxy Service; a sidecar would share the Pod network
// namespace and could not be enforced by NetworkPolicy.
type K8sBackend struct {
	cfg        K8sConfig
	client     kubernetes.Interface
	restConfig *rest.Config

	mu    sync.Mutex
	tasks map[string]*k8sTask
}

// NewK8sBackend builds an in-cluster Kubernetes backend.
func NewK8sBackend(cfg K8sConfig) (*K8sBackend, error) {
	cfg = cfg.withDefaults()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	var (
		rc  *rest.Config
		err error
	)
	if cfg.Kubeconfig != "" {
		rc, err = clientcmd.BuildConfigFromFlags("", cfg.Kubeconfig)
	} else {
		rc, err = rest.InClusterConfig()
	}
	if err != nil {
		return nil, fmt.Errorf("k8s sandbox: build rest config: %w", err)
	}
	client, err := kubernetes.NewForConfig(rc)
	if err != nil {
		return nil, fmt.Errorf("k8s sandbox: build clientset: %w", err)
	}
	return NewK8sBackendWithClient(cfg, client, rc), nil
}

// NewK8sBackendWithClient is the test seam.
func NewK8sBackendWithClient(cfg K8sConfig, client kubernetes.Interface, rc *rest.Config) *K8sBackend {
	cfg = cfg.withDefaults()
	return &K8sBackend{cfg: cfg, client: client, restConfig: rc, tasks: map[string]*k8sTask{}}
}

// Ping verifies the Kubernetes API is reachable.
func (b *K8sBackend) Ping(ctx context.Context) error {
	_, err := b.client.Discovery().ServerVersion()
	return err
}

// Recover adopts the Pods labelled by a previous runner instance.
func (b *K8sBackend) Recover(ctx context.Context) (int, error) {
	pods, err := b.client.CoreV1().Pods(b.cfg.Namespace).List(ctx, metav1.ListOptions{
		LabelSelector: "artex.managed_by=artex-runner",
	})
	if err != nil {
		return 0, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for i := range pods.Items {
		pod := &pods.Items[i]
		taskID := strings.TrimSpace(pod.Labels[LabelTask])
		if taskID == "" {
			continue
		}
		task := b.tasks[taskID]
		if task == nil {
			task = &k8sTask{taskID: taskID}
			b.tasks[taskID] = task
		}
		switch pod.Labels[LabelComponent] {
		case ComponentWorker:
			task.workerPod = pod.Name
		case ComponentProxy:
			task.proxyPod = pod.Name
			task.proxyService = k8sProxyName(taskID)
		}
	}
	return len(b.tasks), nil
}

// WorkerCount returns the number of tracked tasks.
func (b *K8sBackend) WorkerCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.tasks)
}

func (b *K8sBackend) getTask(taskID string) *k8sTask {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.tasks[taskID]
}

func (b *K8sBackend) getOrCreateTask(taskID string) *k8sTask {
	b.mu.Lock()
	defer b.mu.Unlock()
	task := b.tasks[taskID]
	if task == nil {
		task = &k8sTask{taskID: taskID}
		b.tasks[taskID] = task
	}
	return task
}

func (b *K8sBackend) dropTask(taskID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.tasks, taskID)
}

// Exec runs argv inside the task worker Pod, wrapped by artex-exec-wrap so the
// timeout, process group and exit-code contract match the Docker backend.
func (b *K8sBackend) Exec(ctx context.Context, taskID string, req ExecRequest) (ExecResponse, error) {
	if err := ValidateTaskID(taskID); err != nil {
		return ExecResponse{}, err
	}
	if err := ValidateExecRequest(&req); err != nil {
		return ExecResponse{}, err
	}
	caps := normalizeCapabilities(req.Capabilities)
	if err := validateCapabilities(caps); err != nil {
		return ExecResponse{}, err
	}
	task := b.getOrCreateTask(taskID)
	task.cleanupMu.Lock()
	scopeHash := k8sScopeHash(req.ScopeDomains, req.ScopeCIDRs, b.cfg.ProxyMode, caps)
	if err := b.ensureTask(ctx, task, scopeHash, req.ScopeDomains, req.ScopeCIDRs, caps); err != nil {
		task.cleanupMu.Unlock()
		return ExecResponse{}, err
	}
	workerPod := task.workerPod
	task.cleanupMu.Unlock()

	command, err := k8sExecCommand(req)
	if err != nil {
		return ExecResponse{}, err
	}
	timeoutMS := req.TimeoutMS
	if timeoutMS <= 0 {
		timeoutMS = DefaultTimeoutMS
	}
	if timeoutMS > MaxTimeoutMS {
		timeoutMS = MaxTimeoutMS
	}

	execOpts := &corev1.PodExecOptions{
		Container: "worker",
		Command:   command,
		Stdout:    true,
		Stderr:    true,
		TTY:       false,
	}
	reqURL := b.client.CoreV1().RESTClient().Post().
		Resource("pods").
		Name(workerPod).
		Namespace(b.cfg.Namespace).
		SubResource("exec").
		VersionedParams(execOpts, scheme.ParameterCodec)
	executor, err := remotecommand.NewSPDYExecutor(b.restConfig, "POST", reqURL.URL())
	if err != nil {
		return ExecResponse{}, fmt.Errorf("k8s sandbox: exec stream: %w", err)
	}

	started := time.Now()
	out := &limitedBuffer{limit: MaxOutputBytes}
	errOut := &limitedBuffer{limit: MaxOutputBytes}
	execCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMS+5_000)*time.Millisecond)
	defer cancel()
	streamErr := executor.StreamWithContext(execCtx, remotecommand.StreamOptions{Stdout: out, Stderr: errOut})

	exitCode := 0
	timedOut := false
	if streamErr != nil {
		var exitErr k8sexec.CodeExitError
		switch {
		case errors.As(streamErr, &exitErr):
			exitCode = exitErr.Code
		case execCtx.Err() != nil:
			timedOut = true
			exitCode = 124
		case apierrors.IsNotFound(streamErr):
			b.dropTask(taskID)
			return ExecResponse{}, ErrNotFound
		default:
			return ExecResponse{}, fmt.Errorf("k8s sandbox: exec: %w", streamErr)
		}
	}
	if exitCode == 124 && time.Since(started) >= time.Duration(timeoutMS)*time.Millisecond {
		timedOut = true
	}
	return ExecResponse{
		ExitCode:   exitCode,
		Stdout:     out.String(),
		Stderr:     errOut.String(),
		Truncated:  out.truncated || errOut.truncated,
		TimedOut:   timedOut,
		DurationMS: time.Since(started).Milliseconds(),
	}, nil
}

// Kill asks the worker to kill every uid-10001 process, then removes the Pod
// if the in-Pod kill cannot be confirmed.
func (b *K8sBackend) Kill(ctx context.Context, taskID string) error {
	if err := ValidateTaskID(taskID); err != nil {
		return err
	}
	task := b.getTask(taskID)
	if task == nil || task.workerPod == "" {
		return ErrNotFound
	}
	task.cleanupMu.Lock()
	defer task.cleanupMu.Unlock()
	if err := b.execSimple(ctx, task.workerPod, []string{"/usr/local/bin/artex-exec-wrap", "--kill-uid", strconv.Itoa(WorkerUID)}, 30*time.Second); err != nil {
		if apierrors.IsNotFound(err) {
			b.dropTask(taskID)
			return ErrNotFound
		}
		// Best effort: removing the worker Pod also kills its PID namespace.
		_ = b.deletePodAndWait(ctx, task.workerPod)
		task.workerPod = ""
		return err
	}
	return nil
}

// Delete removes every Pod, Service and NetworkPolicy owned by the task.
func (b *K8sBackend) Delete(ctx context.Context, taskID string) error {
	if err := ValidateTaskID(taskID); err != nil {
		return err
	}
	task := b.getTask(taskID)
	if task == nil {
		return nil
	}
	task.cleanupMu.Lock()
	defer task.cleanupMu.Unlock()
	var errs []error
	workerPod := task.workerPod
	if workerPod == "" {
		workerPod = k8sWorkerName(taskID)
	}
	if err := b.deletePodAndWait(ctx, workerPod); err != nil && !apierrors.IsNotFound(err) {
		errs = append(errs, err)
	}
	proxyPod := task.proxyPod
	if proxyPod == "" {
		proxyPod = k8sProxyName(taskID)
	}
	if err := b.deletePodAndWait(ctx, proxyPod); err != nil && !apierrors.IsNotFound(err) {
		errs = append(errs, err)
	}
	if err := b.client.CoreV1().Services(b.cfg.Namespace).Delete(ctx, k8sProxyName(taskID), metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
		errs = append(errs, err)
	}
	if err := b.client.NetworkingV1().NetworkPolicies(b.cfg.Namespace).Delete(ctx, k8sWorkerPolicyName(taskID), metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
		errs = append(errs, err)
	}
	b.dropTask(taskID)
	return errors.Join(errs...)
}

func (b *K8sBackend) deletePod(ctx context.Context, name string) error {
	grace := int64(0)
	return b.client.CoreV1().Pods(b.cfg.Namespace).Delete(ctx, name, metav1.DeleteOptions{GracePeriodSeconds: &grace})
}

// deletePodAndWait removes a Pod and waits until its name is free, so a
// recreate after a scope change or a failed Pod does not race termination.
func (b *K8sBackend) deletePodAndWait(ctx context.Context, name string) error {
	if err := b.deletePod(ctx, name); err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	return wait.PollUntilContextTimeout(ctx, 200*time.Millisecond, 30*time.Second, true, func(ctx context.Context) (bool, error) {
		if _, err := b.client.CoreV1().Pods(b.cfg.Namespace).Get(ctx, name, metav1.GetOptions{}); apierrors.IsNotFound(err) {
			return true, nil
		} else if err != nil {
			return false, err
		}
		return false, nil
	})
}

// execSimple runs a lifecycle command (kill / probe) without the user argv.
func (b *K8sBackend) execSimple(ctx context.Context, pod string, command []string, timeout time.Duration) error {
	execOpts := &corev1.PodExecOptions{Container: "worker", Command: command, Stdout: true, Stderr: true}
	reqURL := b.client.CoreV1().RESTClient().Post().
		Resource("pods").
		Name(pod).
		Namespace(b.cfg.Namespace).
		SubResource("exec").
		VersionedParams(execOpts, scheme.ParameterCodec)
	executor, err := remotecommand.NewSPDYExecutor(b.restConfig, "POST", reqURL.URL())
	if err != nil {
		return err
	}
	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var sink bytes.Buffer
	return executor.StreamWithContext(execCtx, remotecommand.StreamOptions{Stdout: &sink, Stderr: &sink})
}

// limitedBuffer caps one exec stream at limit bytes and records truncation.
type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (w *limitedBuffer) Write(p []byte) (int, error) {
	if w.limit <= 0 {
		return len(p), nil
	}
	remaining := w.limit - w.buf.Len()
	if remaining <= 0 {
		w.truncated = true
		return len(p), nil
	}
	if len(p) > remaining {
		_, _ = w.buf.Write(p[:remaining])
		w.truncated = true
		return len(p), nil
	}
	_, _ = w.buf.Write(p)
	return len(p), nil
}

func (w *limitedBuffer) String() string { return w.buf.String() }
