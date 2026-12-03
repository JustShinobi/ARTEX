package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/wait"
)

func k8sWorkerName(taskID string) string       { return "artex-worker-" + taskID }
func k8sProxyName(taskID string) string        { return "artex-egress-" + taskID }
func k8sWorkerPolicyName(taskID string) string { return "artex-worker-" + taskID }

func k8sLabels(taskID, component string) map[string]string {
	return map[string]string{
		LabelTask:                   taskID,
		LabelComponent:              component,
		LabelManagedBy:              ManagedByRunner,
		"app.kubernetes.io/name":    "artex-" + component,
		"app.kubernetes.io/part-of": "artex",
	}
}

func boolPtr(v bool) *bool    { return &v }
func int64Ptr(v int64) *int64 { return &v }
func int32Ptr(v int32) *int32 { return &v }

func podSecurityContext(withPing bool) *corev1.PodSecurityContext {
	sc := &corev1.PodSecurityContext{
		RunAsUser:    int64Ptr(WorkerUID),
		RunAsGroup:   int64Ptr(WorkerGID),
		RunAsNonRoot: boolPtr(true),
		FSGroup:      int64Ptr(WorkerGID),
		SeccompProfile: &corev1.SeccompProfile{
			Type: corev1.SeccompProfileTypeRuntimeDefault,
		},
	}
	if withPing {
		sc.Sysctls = []corev1.Sysctl{{Name: "net.ipv4.ping_group_range", Value: "0 2147483647"}}
	}
	return sc
}

func containerSecurityContext() *corev1.SecurityContext {
	return &corev1.SecurityContext{
		RunAsUser:                int64Ptr(WorkerUID),
		RunAsGroup:               int64Ptr(WorkerGID),
		RunAsNonRoot:             boolPtr(true),
		AllowPrivilegeEscalation: boolPtr(false),
		ReadOnlyRootFilesystem:   boolPtr(true),
		Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
		SeccompProfile: &corev1.SeccompProfile{
			Type: corev1.SeccompProfileTypeRuntimeDefault,
		},
	}
}

func imagePullSecrets(secret string) []corev1.LocalObjectReference {
	if strings.TrimSpace(secret) == "" {
		return nil
	}
	return []corev1.LocalObjectReference{{Name: secret}}
}

func resourceRequirements(cpuReq, cpuLimit, memReq, memLimit string) corev1.ResourceRequirements {
	return corev1.ResourceRequirements{
		Requests: corev1.ResourceList{
			corev1.ResourceCPU:    mustQuantity(cpuReq),
			corev1.ResourceMemory: mustQuantity(memReq),
		},
		Limits: corev1.ResourceList{
			corev1.ResourceCPU:    mustQuantity(cpuLimit),
			corev1.ResourceMemory: mustQuantity(memLimit),
		},
	}
}

func mustQuantity(raw string) resource.Quantity {
	q, err := resource.ParseQuantity(raw)
	if err != nil {
		panic(err)
	}
	return q
}

func quantityPtr(raw string) *resource.Quantity {
	q := mustQuantity(raw)
	return &q
}

// buildProxyService is the stable DNS name the worker uses for its egress
// proxy. A headless Service survives proxy Pod recreation.
func buildProxyService(cfg K8sConfig, taskID string) *corev1.Service {
	labels := k8sLabels(taskID, ComponentProxy)
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      k8sProxyName(taskID),
			Namespace: cfg.Namespace,
			Labels:    labels,
		},
		Spec: corev1.ServiceSpec{
			ClusterIP: corev1.ClusterIPNone,
			Selector:  labels,
			Ports: []corev1.ServicePort{
				{Name: "http", Port: DefaultProxyPort, TargetPort: intstr.FromInt(DefaultProxyPort)},
				{Name: "socks", Port: DefaultSocksPort, TargetPort: intstr.FromInt(DefaultSocksPort)},
			},
		},
	}
}

func buildProxyPod(cfg K8sConfig, taskID, node string, domains, cidrs []string) *corev1.Pod {
	labels := k8sLabels(taskID, ComponentProxy)
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      k8sProxyName(taskID),
			Namespace: cfg.Namespace,
			Labels:    labels,
		},
		Spec: corev1.PodSpec{
			ServiceAccountName:            cfg.ServiceAccount,
			AutomountServiceAccountToken:  boolPtr(false),
			RestartPolicy:                 corev1.RestartPolicyAlways,
			TerminationGracePeriodSeconds: int64Ptr(10),
			EnableServiceLinks:            boolPtr(false),
			NodeName:                      node,
			ImagePullSecrets:              imagePullSecrets(cfg.ImagePullSecret),
			SecurityContext:               podSecurityContext(false),
			Containers: []corev1.Container{{
				Name:            "proxy",
				Image:           cfg.ProxyImage,
				ImagePullPolicy: corev1.PullIfNotPresent,
				Env: []corev1.EnvVar{
					{Name: "ARTEX_TASK_ID", Value: taskID},
					{Name: "ARTEX_SCOPE_DOMAINS", Value: strings.Join(domains, ",")},
					{Name: "ARTEX_SCOPE_CIDRS", Value: strings.Join(cidrs, ",")},
					{Name: "ARTEX_PROXY_PORT", Value: strconv.Itoa(DefaultProxyPort)},
					{Name: "ARTEX_SOCKS_PORT", Value: strconv.Itoa(DefaultSocksPort)},
					{Name: "ARTEX_EGRESS_LOG_PATH", Value: cfg.AuditLogPath},
				},
				Ports: []corev1.ContainerPort{
					{Name: "http", ContainerPort: DefaultProxyPort, Protocol: corev1.ProtocolTCP},
					{Name: "socks", ContainerPort: DefaultSocksPort, Protocol: corev1.ProtocolTCP},
				},
				Resources: resourceRequirements(
					cfg.ProxyCPURequest.String(), cfg.ProxyCPULimit.String(),
					cfg.ProxyMemoryRequest.String(), cfg.ProxyMemoryLimit.String(),
				),
				SecurityContext: containerSecurityContext(),
				ReadinessProbe: &corev1.Probe{
					ProbeHandler: corev1.ProbeHandler{
						TCPSocket: &corev1.TCPSocketAction{Port: intstr.FromInt(DefaultProxyPort)},
					},
					InitialDelaySeconds: 1,
					PeriodSeconds:       2,
					FailureThreshold:    30,
				},
				VolumeMounts: []corev1.VolumeMount{{
					Name:      "audit",
					MountPath: "/audit",
				}},
			}},
			Volumes: []corev1.Volume{{
				Name: "audit",
				VolumeSource: corev1.VolumeSource{
					EmptyDir: &corev1.EmptyDirVolumeSource{SizeLimit: quantityPtr("256Mi")},
				},
			}},
		},
	}
}

func buildWorkerPod(cfg K8sConfig, taskID, node string, wifi bool) *corev1.Pod {
	labels := k8sLabels(taskID, ComponentWorker)
	env := []corev1.EnvVar{
		{Name: "PATH", Value: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
		{Name: "HOME", Value: "/home/exec"},
		{Name: "LANG", Value: "C.UTF-8"},
		{Name: "TERM", Value: "xterm"},
	}
	if cfg.ProxyMode != K8sProxyModeDirect {
		proxyURL := fmt.Sprintf("http://%s:%d", k8sProxyName(taskID), DefaultProxyPort)
		socksURL := fmt.Sprintf("socks5h://%s:%d", k8sProxyName(taskID), DefaultSocksPort)
		env = append(env,
			corev1.EnvVar{Name: "HTTP_PROXY", Value: proxyURL},
			corev1.EnvVar{Name: "HTTPS_PROXY", Value: proxyURL},
			corev1.EnvVar{Name: "ALL_PROXY", Value: socksURL},
			corev1.EnvVar{Name: "NO_PROXY", Value: "localhost,127.0.0.1"},
			corev1.EnvVar{Name: "http_proxy", Value: proxyURL},
			corev1.EnvVar{Name: "https_proxy", Value: proxyURL},
			corev1.EnvVar{Name: "all_proxy", Value: socksURL},
			corev1.EnvVar{Name: "no_proxy", Value: "localhost,127.0.0.1"},
		)
	}
	volumeMounts := []corev1.VolumeMount{
		{Name: "workspace", MountPath: "/workspace", SubPath: cfg.WorkspaceSubpath + "/" + taskID},
		{Name: "tmp", MountPath: "/tmp"},
		{Name: "home", MountPath: "/home/exec"},
	}
	volumes := []corev1.Volume{
		{
			Name: "workspace",
			VolumeSource: corev1.VolumeSource{
				PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: cfg.WorkspacePVC},
			},
		},
		{
			Name: "tmp",
			VolumeSource: corev1.VolumeSource{
				EmptyDir: &corev1.EmptyDirVolumeSource{SizeLimit: quantityPtr("512Mi")},
			},
		},
		{
			Name: "home",
			VolumeSource: corev1.VolumeSource{
				EmptyDir: &corev1.EmptyDirVolumeSource{SizeLimit: quantityPtr("128Mi")},
			},
		},
	}
	if wifi {
		volumeMounts = append(volumeMounts,
			corev1.VolumeMount{Name: "wifi-cli", MountPath: "/usr/local/sbin", ReadOnly: true},
			corev1.VolumeMount{Name: "wifi-rpc-auth", MountPath: "/etc/artex-wifi", ReadOnly: true},
		)
		volumes = append(volumes,
			corev1.Volume{
				Name: "wifi-cli",
				VolumeSource: corev1.VolumeSource{
					ConfigMap: &corev1.ConfigMapVolumeSource{
						LocalObjectReference: corev1.LocalObjectReference{Name: cfg.WifiConfigMap},
						DefaultMode:          int32Ptr(0o555),
					},
				},
			},
			corev1.Volume{
				Name: "wifi-rpc-auth",
				VolumeSource: corev1.VolumeSource{
					Secret: &corev1.SecretVolumeSource{
						SecretName:  cfg.WifiSecret,
						DefaultMode: int32Ptr(0o440),
					},
				},
			},
		)
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      k8sWorkerName(taskID),
			Namespace: cfg.Namespace,
			Labels:    labels,
		},
		Spec: corev1.PodSpec{
			ServiceAccountName:            cfg.ServiceAccount,
			AutomountServiceAccountToken:  boolPtr(false),
			RestartPolicy:                 corev1.RestartPolicyAlways,
			TerminationGracePeriodSeconds: int64Ptr(10),
			EnableServiceLinks:            boolPtr(false),
			NodeName:                      node,
			ImagePullSecrets:              imagePullSecrets(cfg.ImagePullSecret),
			SecurityContext:               podSecurityContext(true),
			Containers: []corev1.Container{{
				Name:            "worker",
				Image:           cfg.WorkerImage,
				ImagePullPolicy: corev1.PullIfNotPresent,
				Command:         []string{"/usr/local/bin/artex-exec-wrap", "--init"},
				WorkingDir:      "/workspace",
				Env:             env,
				Resources: resourceRequirements(
					cfg.WorkerCPURequest.String(), cfg.WorkerCPULimit.String(),
					cfg.WorkerMemoryRequest.String(), cfg.WorkerMemoryLimit.String(),
				),
				SecurityContext: containerSecurityContext(),
				VolumeMounts:    volumeMounts,
			}},
			Volumes: volumes,
		},
	}
}

func buildWorkerNetworkPolicy(cfg K8sConfig, taskID string, cidrs []string, wifi bool) *networkingv1.NetworkPolicy {
	labels := k8sLabels(taskID, ComponentWorker)
	tcp := corev1.ProtocolTCP
	udp := corev1.ProtocolUDP
	egress := []networkingv1.NetworkPolicyEgressRule{
		{
			To: []networkingv1.NetworkPolicyPeer{{
				NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "kube-system"}},
				PodSelector:       &metav1.LabelSelector{MatchLabels: map[string]string{"k8s-app": "kube-dns"}},
			}},
			Ports: []networkingv1.NetworkPolicyPort{
				{Protocol: &udp, Port: intstrPtr(53)},
				{Protocol: &tcp, Port: intstrPtr(53)},
			},
		},
	}
	if cfg.ProxyMode != K8sProxyModeDirect {
		egress = append(egress, networkingv1.NetworkPolicyEgressRule{
			To: []networkingv1.NetworkPolicyPeer{{
				PodSelector: &metav1.LabelSelector{MatchLabels: k8sLabels(taskID, ComponentProxy)},
			}},
			Ports: []networkingv1.NetworkPolicyPort{
				{Protocol: &tcp, Port: intstrPtr(DefaultProxyPort)},
				{Protocol: &tcp, Port: intstrPtr(DefaultSocksPort)},
			},
		})
	}
	if cfg.ProxyMode != K8sProxyModeProxy {
		for _, raw := range normalizeCIDRs(cidrs) {
			egress = append(egress, networkingv1.NetworkPolicyEgressRule{
				To: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: raw}}},
			})
		}
	}
	if wifi {
		egress = append(egress, networkingv1.NetworkPolicyEgressRule{
			To: []networkingv1.NetworkPolicyPeer{{
				NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": cfg.WifiNamespace}},
				PodSelector:       &metav1.LabelSelector{MatchLabels: map[string]string{cfg.WifiPodLabelKey: cfg.WifiPodLabelVal}},
			}},
			Ports: []networkingv1.NetworkPolicyPort{
				{Protocol: &tcp, Port: intstrPtr(int32(cfg.WifiPort))},
			},
		})
	}
	return &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      k8sWorkerPolicyName(taskID),
			Namespace: cfg.Namespace,
			Labels:    labels,
		},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: labels},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress},
			Ingress:     []networkingv1.NetworkPolicyIngressRule{},
			Egress:      egress,
		},
	}
}

func intstrPtr(v int32) *intstr.IntOrString {
	x := intstr.FromInt32(v)
	return &x
}

func normalizeCIDRs(raw []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(item)
		if err != nil {
			continue
		}
		s := prefix.Masked().String()
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func k8sScopeHash(domains, cidrs []string, mode string, capabilities []string) string {
	d := append([]string(nil), domains...)
	c := append([]string(nil), cidrs...)
	caps := append([]string(nil), capabilities...)
	sort.Strings(d)
	sort.Strings(c)
	sort.Strings(caps)
	sum := sha256.Sum256([]byte(mode + "|" + strings.Join(d, ",") + "|" + strings.Join(c, ",") + "|" + strings.Join(caps, ",")))
	return hex.EncodeToString(sum[:])
}

func k8sExecCommand(req ExecRequest) ([]string, error) {
	if len(req.Argv) == 0 {
		return nil, fmt.Errorf("empty argv")
	}
	workdir := strings.TrimSpace(req.Workdir)
	if workdir == "" {
		workdir = "/workspace"
	}
	clean := path.Clean(workdir)
	if clean != "/workspace" && !strings.HasPrefix(clean, "/workspace/") {
		return nil, fmt.Errorf("workdir %q escapes /workspace", workdir)
	}
	timeout := req.TimeoutMS
	if timeout <= 0 {
		timeout = DefaultTimeoutMS
	}
	if timeout > MaxTimeoutMS {
		timeout = MaxTimeoutMS
	}
	keys := make([]string, 0, len(req.Env))
	for k := range req.Env {
		if strings.ContainsAny(k, "=\x00") {
			return nil, fmt.Errorf("invalid env key %q", k)
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	args := []string{"/usr/bin/env", "-C", clean}
	for _, k := range keys {
		args = append(args, k+"="+req.Env[k])
	}
	args = append(args, "/usr/local/bin/artex-exec-wrap", strconv.Itoa(timeout), "--")
	args = append(args, req.Argv...)
	return args, nil
}

func (b *K8sBackend) ensureTask(ctx context.Context, task *k8sTask, scopeHash string, domains, cidrs, capabilities []string) error {
	if task.scopeHash != scopeHash {
		if task.workerPod != "" {
			_ = b.deletePodAndWait(ctx, task.workerPod)
			task.workerPod = ""
		}
		if task.proxyPod != "" {
			_ = b.deletePodAndWait(ctx, task.proxyPod)
			task.proxyPod = ""
		}
		if task.proxyService != "" {
			_ = b.client.CoreV1().Services(b.cfg.Namespace).Delete(ctx, task.proxyService, metav1.DeleteOptions{})
			task.proxyService = ""
		}
		if task.workerPolicy != "" {
			_ = b.client.NetworkingV1().NetworkPolicies(b.cfg.Namespace).Delete(ctx, task.workerPolicy, metav1.DeleteOptions{})
			task.workerPolicy = ""
		}
		task.scopeHash = scopeHash
	}
	node := b.resolveNode(ctx)
	wifi := hasCapability(capabilities, "wifi")
	if b.cfg.ProxyMode != K8sProxyModeDirect {
		svc := buildProxyService(b.cfg, task.taskID)
		if err := b.ensureService(ctx, svc); err != nil {
			return err
		}
		task.proxyService = svc.Name
		proxy := buildProxyPod(b.cfg, task.taskID, node, domains, cidrs)
		if err := b.ensurePod(ctx, proxy, true); err != nil {
			return err
		}
		task.proxyPod = proxy.Name
	}
	worker := buildWorkerPod(b.cfg, task.taskID, node, wifi)
	if err := b.ensurePod(ctx, worker, false); err != nil {
		return err
	}
	task.workerPod = worker.Name
	policy := buildWorkerNetworkPolicy(b.cfg, task.taskID, cidrs, wifi)
	if err := b.ensureNetworkPolicy(ctx, policy); err != nil {
		return err
	}
	task.workerPolicy = policy.Name
	return nil
}

func (b *K8sBackend) resolveNode(ctx context.Context) string {
	if b.cfg.NodeName != "" {
		return b.cfg.NodeName
	}
	pods, err := b.client.CoreV1().Pods(b.cfg.Namespace).List(ctx, metav1.ListOptions{
		LabelSelector: "app.kubernetes.io/name=artex",
	})
	if err != nil {
		return ""
	}
	for i := range pods.Items {
		if node := pods.Items[i].Spec.NodeName; node != "" {
			return node
		}
	}
	return ""
}

func (b *K8sBackend) ensureService(ctx context.Context, svc *corev1.Service) error {
	cur, err := b.client.CoreV1().Services(b.cfg.Namespace).Get(ctx, svc.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		_, err = b.client.CoreV1().Services(b.cfg.Namespace).Create(ctx, svc, metav1.CreateOptions{})
		return err
	}
	if err != nil {
		return err
	}
	svc.ResourceVersion = cur.ResourceVersion
	svc.Spec.ClusterIP = cur.Spec.ClusterIP
	_, err = b.client.CoreV1().Services(b.cfg.Namespace).Update(ctx, svc, metav1.UpdateOptions{})
	return err
}

func (b *K8sBackend) ensurePod(ctx context.Context, pod *corev1.Pod, requireReady bool) error {
	cur, err := b.client.CoreV1().Pods(b.cfg.Namespace).Get(ctx, pod.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		if _, err := b.client.CoreV1().Pods(b.cfg.Namespace).Create(ctx, pod, metav1.CreateOptions{}); err != nil {
			return err
		}
	} else if err != nil {
		return err
	} else if cur.Status.Phase == corev1.PodFailed || cur.Status.Phase == corev1.PodSucceeded {
		if err := b.deletePodAndWait(ctx, pod.Name); err != nil {
			return err
		}
		if _, err := b.client.CoreV1().Pods(b.cfg.Namespace).Create(ctx, pod, metav1.CreateOptions{}); err != nil {
			return err
		}
	}
	return b.waitForPod(ctx, pod.Name, requireReady)
}

func (b *K8sBackend) waitForPod(ctx context.Context, name string, requireReady bool) error {
	return wait.PollUntilContextTimeout(ctx, 500*time.Millisecond, 3*time.Minute, true, func(ctx context.Context) (bool, error) {
		pod, err := b.client.CoreV1().Pods(b.cfg.Namespace).Get(ctx, name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		switch pod.Status.Phase {
		case corev1.PodFailed, corev1.PodSucceeded:
			return false, fmt.Errorf("pod %s ended in phase %s", name, pod.Status.Phase)
		case corev1.PodRunning:
			if !requireReady || podReady(pod) {
				return true, nil
			}
		}
		if reason := podWaitingReason(pod); reason != "" {
			return false, fmt.Errorf("pod %s is waiting: %s", name, reason)
		}
		return false, nil
	})
}

func podReady(pod *corev1.Pod) bool {
	for _, c := range pod.Status.Conditions {
		if c.Type == corev1.PodReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}

func podWaitingReason(pod *corev1.Pod) string {
	for _, cs := range pod.Status.ContainerStatuses {
		if cs.State.Waiting == nil {
			continue
		}
		switch cs.State.Waiting.Reason {
		case "ImagePullBackOff", "ErrImagePull", "CrashLoopBackOff", "CreateContainerConfigError":
			return cs.State.Waiting.Reason + ": " + cs.State.Waiting.Message
		}
	}
	return ""
}

func (b *K8sBackend) ensureNetworkPolicy(ctx context.Context, policy *networkingv1.NetworkPolicy) error {
	cur, err := b.client.NetworkingV1().NetworkPolicies(b.cfg.Namespace).Get(ctx, policy.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		_, err = b.client.NetworkingV1().NetworkPolicies(b.cfg.Namespace).Create(ctx, policy, metav1.CreateOptions{})
		return err
	}
	if err != nil {
		return err
	}
	policy.ResourceVersion = cur.ResourceVersion
	_, err = b.client.NetworkingV1().NetworkPolicies(b.cfg.Namespace).Update(ctx, policy, metav1.UpdateOptions{})
	return err
}
