package sandbox

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func testK8sConfig() K8sConfig {
	return K8sConfig{
		Namespace:        "artex-test",
		WorkerImage:      "registry.example/worker@sha256:aaa",
		ProxyImage:       "registry.example/proxy@sha256:bbb",
		ServiceAccount:   "artex-worker",
		ImagePullSecret:  "zot-pull",
		WorkspacePVC:     "artex-tasks",
		WorkspaceSubpath: "tasks",
		ProxyMode:        K8sProxyModeHybrid,
	}
}

func TestK8sConfigFromEnvDefaults(t *testing.T) {
	t.Setenv(EnvK8sNamespace, "artex-test")
	t.Setenv(EnvK8sProxyMode, "direct")
	t.Setenv(EnvK8sWorkspacePVC, "artex-tasks")
	t.Setenv(EnvK8sNodeName, "node-a")
	cfg, err := K8sConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Namespace != "artex-test" || cfg.ProxyMode != K8sProxyModeDirect || cfg.WorkspacePVC != "artex-tasks" || cfg.NodeName != "node-a" {
		t.Fatalf("unexpected config: %#v", cfg)
	}
	if cfg.WorkerCPURequest.IsZero() || cfg.WorkerMemoryLimit.IsZero() {
		t.Fatalf("resource defaults missing: %#v", cfg)
	}
}

func TestK8sBuildWorkerPod(t *testing.T) {
	cfg := testK8sConfig().withDefaults()
	pod := buildWorkerPod(cfg, "42", "node-a", false)
	if pod.Name != "artex-worker-42" || pod.Namespace != "artex-test" {
		t.Fatalf("unexpected pod name/namespace: %s/%s", pod.Namespace, pod.Name)
	}
	if pod.Spec.NodeName != "node-a" {
		t.Fatalf("nodeName = %q", pod.Spec.NodeName)
	}
	if pod.Labels[LabelTask] != "42" || pod.Labels[LabelComponent] != ComponentWorker {
		t.Fatalf("labels = %#v", pod.Labels)
	}
	if pod.Spec.SecurityContext == nil || len(pod.Spec.SecurityContext.Sysctls) != 1 || pod.Spec.SecurityContext.Sysctls[0].Name != "net.ipv4.ping_group_range" {
		t.Fatalf("missing ping_group_range sysctl: %#v", pod.Spec.SecurityContext)
	}
	c := pod.Spec.Containers[0]
	if c.SecurityContext == nil || c.SecurityContext.ReadOnlyRootFilesystem == nil || !*c.SecurityContext.ReadOnlyRootFilesystem {
		t.Fatal("worker rootfs must be read-only")
	}
	if c.SecurityContext.Capabilities == nil || len(c.SecurityContext.Capabilities.Drop) != 1 || c.SecurityContext.Capabilities.Drop[0] != "ALL" {
		t.Fatalf("worker caps = %#v", c.SecurityContext.Capabilities)
	}
	if c.VolumeMounts[0].SubPath != "tasks/42" || c.VolumeMounts[0].MountPath != "/workspace" {
		t.Fatalf("workspace mount = %#v", c.VolumeMounts[0])
	}
	if !envHas(c.Env, "HTTP_PROXY", "http://artex-egress-42:3128") {
		t.Fatalf("missing proxy env: %#v", c.Env)
	}
}

func TestK8sBuildProxy(t *testing.T) {
	cfg := testK8sConfig().withDefaults()
	svc := buildProxyService(cfg, "42")
	if svc.Spec.ClusterIP != corev1.ClusterIPNone {
		t.Fatalf("proxy Service must be headless, got %q", svc.Spec.ClusterIP)
	}
	if len(svc.Spec.Ports) != 2 || svc.Spec.Ports[0].Port != DefaultProxyPort || svc.Spec.Ports[1].Port != DefaultSocksPort {
		t.Fatalf("proxy ports = %#v", svc.Spec.Ports)
	}
	pod := buildProxyPod(cfg, "42", "node-a", []string{"example.com"}, []string{"192.168.1.1/32"})
	if pod.Name != "artex-egress-42" || pod.Spec.Containers[0].ReadinessProbe == nil {
		t.Fatalf("proxy pod = %#v", pod)
	}
	if !envHas(pod.Spec.Containers[0].Env, "ARTEX_SCOPE_CIDRS", "192.168.1.1/32") {
		t.Fatalf("proxy scope env = %#v", pod.Spec.Containers[0].Env)
	}
}

func TestK8sWorkerNetworkPolicyModes(t *testing.T) {
	cfg := testK8sConfig().withDefaults()
	hybrid := buildWorkerNetworkPolicy(cfg, "42", []string{"192.168.1.1/32", "10.0.0.0/8", "bad-cidr"}, false)
	if len(hybrid.Spec.Egress) != 4 {
		t.Fatalf("hybrid egress rules = %d, want 4 (dns + proxy + 2 cidrs)", len(hybrid.Spec.Egress))
	}
	found := false
	for _, rule := range hybrid.Spec.Egress {
		for _, peer := range rule.To {
			if peer.IPBlock != nil && peer.IPBlock.CIDR == "192.168.1.1/32" {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("approved CIDR missing from hybrid policy: %#v", hybrid.Spec.Egress)
	}
	if hybrid.Spec.PodSelector.MatchLabels[LabelComponent] != ComponentWorker {
		t.Fatalf("policy selector = %#v", hybrid.Spec.PodSelector)
	}

	proxyOnly := testK8sConfig()
	proxyOnly.ProxyMode = K8sProxyModeProxy
	proxyPolicy := buildWorkerNetworkPolicy(proxyOnly.withDefaults(), "42", []string{"192.168.1.1/32"}, false)
	if len(proxyPolicy.Spec.Egress) != 2 {
		t.Fatalf("proxy-only egress rules = %d, want 2 (dns + proxy)", len(proxyPolicy.Spec.Egress))
	}

	direct := testK8sConfig()
	direct.ProxyMode = K8sProxyModeDirect
	directPolicy := buildWorkerNetworkPolicy(direct.withDefaults(), "42", []string{"192.168.1.1/32"}, false)
	if len(directPolicy.Spec.Egress) != 2 {
		t.Fatalf("direct egress rules = %d, want 2 (dns + cidr)", len(directPolicy.Spec.Egress))
	}
	if envHas(buildWorkerPod(direct.withDefaults(), "42", "", false).Spec.Containers[0].Env, "HTTP_PROXY", "http://artex-egress-42:3128") {
		t.Fatal("direct mode must not set HTTP_PROXY")
	}
}

func TestK8sScopeHashStable(t *testing.T) {
	a := k8sScopeHash([]string{"b.example", "a.example"}, []string{"10.0.0.0/8", "192.168.1.1/32"}, K8sProxyModeHybrid, nil)
	b := k8sScopeHash([]string{"a.example", "b.example"}, []string{"192.168.1.1/32", "10.0.0.0/8"}, K8sProxyModeHybrid, nil)
	if a != b {
		t.Fatalf("scope hash must ignore order: %s != %s", a, b)
	}
	c := k8sScopeHash([]string{"a.example"}, []string{"192.168.1.1/32"}, K8sProxyModeProxy, nil)
	if a == c {
		t.Fatal("scope hash must change with mode/scope")
	}
}

func TestK8sExecCommand(t *testing.T) {
	cmd, err := k8sExecCommand(ExecRequest{
		Argv:      []string{"bash", "-lc", "id"},
		Workdir:   "/workspace/sub",
		TimeoutMS: 1234,
		Env:       map[string]string{"B": "2", "A": "1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(cmd, "\x00")
	want := strings.Join([]string{"/usr/bin/env", "-C", "/workspace/sub", "A=1", "B=2", "/usr/local/bin/artex-exec-wrap", "1234", "--", "bash", "-lc", "id"}, "\x00")
	if got != want {
		t.Fatalf("exec command = %q, want %q", got, want)
	}
	if _, err := k8sExecCommand(ExecRequest{Argv: []string{"id"}, Workdir: "/etc"}); err == nil {
		t.Fatal("workdir outside /workspace must be refused")
	}
	if _, err := k8sExecCommand(ExecRequest{}); err == nil {
		t.Fatal("empty argv must be refused")
	}
}

func TestK8sBackendRecoverAndDelete(t *testing.T) {
	cfg := testK8sConfig().withDefaults()
	client := fake.NewSimpleClientset(
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "artex-worker-42", Namespace: cfg.Namespace, Labels: k8sLabels("42", ComponentWorker)}},
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "artex-egress-42", Namespace: cfg.Namespace, Labels: k8sLabels("42", ComponentProxy)}},
		buildProxyService(cfg, "42"),
		buildWorkerNetworkPolicy(cfg, "42", []string{"192.168.1.1/32"}, false),
	)
	b := NewK8sBackendWithClient(cfg, client, nil)
	n, err := b.Recover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 || b.WorkerCount() != 1 {
		t.Fatalf("recover = %d, workers = %d", n, b.WorkerCount())
	}
	if err := b.Delete(context.Background(), "42"); err != nil {
		t.Fatal(err)
	}
	if b.WorkerCount() != 0 {
		t.Fatal("task must be dropped after delete")
	}
	if _, err := client.CoreV1().Pods(cfg.Namespace).Get(context.Background(), "artex-worker-42", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("worker pod still present: %v", err)
	}
	if _, err := client.NetworkingV1().NetworkPolicies(cfg.Namespace).Get(context.Background(), "artex-worker-42", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("network policy still present: %v", err)
	}
}

func TestK8sBackendPing(t *testing.T) {
	cfg := testK8sConfig().withDefaults()
	b := NewK8sBackendWithClient(cfg, fake.NewSimpleClientset(), nil)
	if err := b.Ping(context.Background()); err != nil {
		t.Fatalf("ping: %v", err)
	}
}

func TestK8sWifiCapability(t *testing.T) {
	cfg := testK8sConfig().withDefaults()
	pod := buildWorkerPod(cfg, "42", "node-a", true)
	mounts := map[string]corev1.VolumeMount{}
	for _, m := range pod.Spec.Containers[0].VolumeMounts {
		mounts[m.Name] = m
	}
	if _, ok := mounts["wifi-cli"]; !ok {
		t.Fatal("wifi worker must mount the wifi-cli ConfigMap")
	}
	if _, ok := mounts["wifi-rpc-auth"]; !ok {
		t.Fatal("wifi worker must mount the wifi-rpc-auth Secret")
	}
	volumes := map[string]corev1.Volume{}
	for _, v := range pod.Spec.Volumes {
		volumes[v.Name] = v
	}
	if volumes["wifi-cli"].ConfigMap == nil || volumes["wifi-cli"].ConfigMap.Name != cfg.WifiConfigMap {
		t.Fatalf("wifi-cli volume = %#v", volumes["wifi-cli"])
	}
	if volumes["wifi-rpc-auth"].Secret == nil || volumes["wifi-rpc-auth"].Secret.SecretName != cfg.WifiSecret {
		t.Fatalf("wifi-rpc-auth volume = %#v", volumes["wifi-rpc-auth"])
	}

	policy := buildWorkerNetworkPolicy(cfg, "42", nil, true)
	found := false
	for _, rule := range policy.Spec.Egress {
		for _, peer := range rule.To {
			if peer.NamespaceSelector == nil || peer.PodSelector == nil {
				continue
			}
			if peer.NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"] == cfg.WifiNamespace &&
				peer.PodSelector.MatchLabels[cfg.WifiPodLabelKey] == cfg.WifiPodLabelVal {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("wifi egress to %s/%s missing: %#v", cfg.WifiNamespace, cfg.WifiPodLabelVal, policy.Spec.Egress)
	}

	a := k8sScopeHash(nil, nil, K8sProxyModeHybrid, []string{"wifi"})
	b := k8sScopeHash(nil, nil, K8sProxyModeHybrid, nil)
	if a == b {
		t.Fatal("scope hash must change with the wifi capability")
	}
	if err := validateCapabilities([]string{"wifi"}); err != nil {
		t.Fatalf("wifi capability rejected: %v", err)
	}
	if err := validateCapabilities([]string{"root"}); err == nil {
		t.Fatal("unknown capability must be rejected")
	}
}

func envHas(env []corev1.EnvVar, name, value string) bool {
	for _, e := range env {
		if e.Name == name && e.Value == value {
			return true
		}
	}
	return false
}
