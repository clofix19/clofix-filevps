package kubernetes

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	k8s "github.com/clofix/filevps/worker/pkg/kubernetes"
)

// Kubectl runs a kubectl-compatible command against the local CKS lab inventory
// (CLOFIX_KUBERNETES_FAKE=1) or executes real kubectl when Fake is false.
func (m *Manager) Kubectl(clusterID string, args []string, stdin string) (string, error) {
	clusterID = strings.TrimSpace(clusterID)
	if clusterID == "" {
		return "", fmt.Errorf("cluster id required (set CLOFIX_CKS_CLUSTER_ID)")
	}
	if len(args) == 0 {
		return kubectlHelp(), nil
	}
	if !m.Fake {
		kc, _, _, err := m.PrepareShellKubeconfig(clusterID)
		if err != nil {
			return "", err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		out, err := m.cmdEnv(ctx, 2*time.Minute, append(os.Environ(), "KUBECONFIG="+kc), "/usr/local/lib/clofix/kubectl.real", args...)
		return string(out), err
	}

	cmd := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]
	switch cmd {
	case "help", "--help", "-h":
		return kubectlHelp(), nil
	case "version":
		return "Client Version: v1.31.4 (CloFix CKS lab)\nKustomize Version: lab\n", nil
	case "api-resources":
		return kubectlAPIResources(), nil
	case "config":
		return m.kubectlConfig(clusterID, rest)
	case "get":
		return m.kubectlGet(clusterID, rest)
	case "describe":
		return m.kubectlDescribe(clusterID, rest)
	case "apply":
		return m.kubectlApply(clusterID, rest, stdin)
	case "delete":
		return m.kubectlDelete(clusterID, rest, stdin)
	case "logs":
		return m.kubectlLogs(clusterID, rest)
	case "scale":
		return m.kubectlScale(clusterID, rest)
	case "rollout":
		return m.kubectlRollout(clusterID, rest)
	case "create":
		return m.kubectlCreate(clusterID, rest, stdin)
	case "exec", "port-forward", "attach", "cp", "debug", "top", "auth", "cordon", "drain", "taint", "label", "annotate", "patch", "edit", "replace", "run", "expose", "set", "wait", "proxy", "cluster-info", "certificate", "completion", "plugin", "kustomize":
		return "", fmt.Errorf("cks lab: %q is not supported in the lab terminal; use a production CKS worker (kubeadm) for full kubectl", cmd)
	default:
		return "", fmt.Errorf("cks lab: unknown command %q\n\n%s", cmd, kubectlHelp())
	}
}

func kubectlHelp() string {
	return `CloFix CKS lab kubectl — manage this cluster from the terminal.

Supported:
  kubectl get TYPE[.VERSION][.GROUP] [NAME] [-n NS] [-A]
  kubectl describe TYPE NAME [-n NS]
  kubectl apply -f FILE|-
  kubectl delete TYPE NAME [-n NS] | kubectl delete -f FILE|-
  kubectl logs POD [-n NS] [--tail=N]
  kubectl scale deploy/NAME --replicas=N [-n NS]
  kubectl rollout restart deploy/NAME [-n NS]
  kubectl create -f FILE|- | kubectl create namespace NAME
  kubectl config current-context|view
  kubectl version
  kubectl api-resources
  kubectl help

Types: pods,deploy,sts,ds,svc,ing,ns,cm,secret,pvc,pv,sa,job,cronjob,hpa,netpol,nodes,all
`
}

func kubectlAPIResources() string {
	return `NAME                SHORTNAMES   NAMESPACED   KIND
namespaces          ns           false        Namespace
nodes               no           false        Node
pods                po           true         Pod
deployments         deploy       true         Deployment
statefulsets        sts          true         StatefulSet
daemonsets          ds           true         DaemonSet
replicasets         rs           true         ReplicaSet
services            svc          true         Service
ingresses           ing          true         Ingress
configmaps          cm           true         ConfigMap
secrets                          true         Secret
persistentvolumeclaims pvc       true         PersistentVolumeClaim
persistentvolumes   pv           false        PersistentVolume
serviceaccounts     sa           true         ServiceAccount
jobs                             true         Job
cronjobs            cj           true         CronJob
horizontalpodautoscalers hpa     true         HorizontalPodAutoscaler
networkpolicies     netpol       true         NetworkPolicy
`
}

func (m *Manager) kubectlConfig(clusterID string, args []string) (string, error) {
	if len(args) == 0 {
		return "", fmt.Errorf("kubectl config requires a subcommand")
	}
	switch strings.ToLower(args[0]) {
	case "current-context":
		return clusterID + "\n", nil
	case "view":
		kc, _, _, err := m.PrepareShellKubeconfig(clusterID)
		if err != nil {
			return "", err
		}
		raw, err := os.ReadFile(kc)
		if err != nil {
			return "", err
		}
		return string(raw), nil
	default:
		return "", fmt.Errorf("cks lab: kubectl config %s unsupported", args[0])
	}
}

func (m *Manager) kubectlGet(clusterID string, args []string) (string, error) {
	ns, allNS, resource, name, err := parseKubectlGetArgs(args)
	if err != nil {
		return "", err
	}
	inv := m.currentInventory(clusterID)
	if resource == "" {
		return "", fmt.Errorf("you must specify the type of resource to get")
	}
	types := splitResourceTypes(resource)
	var b strings.Builder
	for i, t := range types {
		if i > 0 {
			b.WriteString("\n")
		}
		section, err := formatInventoryGet(inv, t, name, ns, allNS, m.recordsNodeNames(clusterID))
		if err != nil {
			return "", err
		}
		b.WriteString(section)
		if !strings.HasSuffix(section, "\n") {
			b.WriteString("\n")
		}
	}
	return b.String(), nil
}

func (m *Manager) recordsNodeNames(clusterID string) []string {
	m.Lock()
	defer m.Unlock()
	out := []string{}
	for _, rec := range m.records {
		if rec.Spec.ID == clusterID || strings.HasPrefix(rec.NodeID, clusterID) || rec.Role != "" {
			if rec.Spec.ID == clusterID || rec.NodeID != "" {
				label := rec.NodeID
				if label == "" {
					label = rec.Spec.ID
				}
				out = append(out, label)
			}
		}
	}
	if len(out) == 0 {
		out = append(out, clusterID+"-cp")
	}
	return out
}

func (m *Manager) kubectlDescribe(clusterID string, args []string) (string, error) {
	ns, _, resource, name, err := parseKubectlGetArgs(args)
	if err != nil {
		return "", err
	}
	if resource == "" || name == "" {
		return "", fmt.Errorf("describe requires TYPE and NAME")
	}
	inv := m.currentInventory(clusterID)
	return formatInventoryDescribe(inv, resource, name, ns), nil
}

func (m *Manager) kubectlApply(clusterID string, args []string, stdin string) (string, error) {
	yamlBody, err := loadKubectlYAML(args, stdin)
	if err != nil {
		return "", err
	}
	op := k8s.Operation{JobID: "ckj-lablocal00000000000000000001", ClusterID: clusterID, Action: k8s.ActionApply, Spec: k8s.Spec{ID: clusterID}, YAML: yamlBody}
	res := m.fakeApply(op)
	if res.State != "SUCCEEDED" {
		return "", fmt.Errorf("%s", res.Error)
	}
	docs := splitYAMLDocuments(yamlBody)
	var b strings.Builder
	for _, doc := range docs {
		kind, name, _ := parseYAMLMeta(doc)
		if name == "" {
			continue
		}
		fmt.Fprintf(&b, "%s/%s configured\n", strings.ToLower(kind), name)
	}
	if b.Len() == 0 {
		return "configured\n", nil
	}
	return b.String(), nil
}

func (m *Manager) kubectlDelete(clusterID string, args []string, stdin string) (string, error) {
	if hasFlag(args, "-f", "--filename") {
		yamlBody, err := loadKubectlYAML(args, stdin)
		if err != nil {
			return "", err
		}
		op := k8s.Operation{JobID: "ckj-lablocal00000000000000000002", ClusterID: clusterID, Action: k8s.ActionDelete, Spec: k8s.Spec{ID: clusterID}, YAML: yamlBody}
		res := m.fakeDelete(op)
		if res.State != "SUCCEEDED" {
			return "", fmt.Errorf("%s", res.Error)
		}
		return "deleted\n", nil
	}
	ns := "default"
	var positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-n" || a == "--namespace":
			if i+1 < len(args) {
				i++
				ns = args[i]
			}
		case strings.HasPrefix(a, "-n=") || strings.HasPrefix(a, "--namespace="):
			ns = strings.SplitN(a, "=", 2)[1]
		case strings.HasPrefix(a, "-"):
			continue
		default:
			positional = append(positional, a)
		}
	}
	if len(positional) < 2 {
		return "", fmt.Errorf("delete requires TYPE and NAME (or -f)")
	}
	kind, name := singularKind(positional[0]), positional[1]
	op := k8s.Operation{JobID: "ckj-lablocal00000000000000000003", ClusterID: clusterID, Action: k8s.ActionDelete, Spec: k8s.Spec{ID: clusterID}, Kind: kind, Name: name, Namespace: ns}
	res := m.fakeDelete(op)
	if res.State != "SUCCEEDED" {
		return "", fmt.Errorf("%s", res.Error)
	}
	return fmt.Sprintf("%s \"%s\" deleted\n", strings.ToLower(kind), name), nil
}

func (m *Manager) kubectlLogs(clusterID string, args []string) (string, error) {
	ns := "default"
	tail := 200
	var name string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-n" || a == "--namespace":
			if i+1 < len(args) {
				i++
				ns = args[i]
			}
		case strings.HasPrefix(a, "-n=") || strings.HasPrefix(a, "--namespace="):
			ns = strings.SplitN(a, "=", 2)[1]
		case strings.HasPrefix(a, "--tail="):
			tail, _ = strconv.Atoi(strings.TrimPrefix(a, "--tail="))
		case a == "--tail" && i+1 < len(args):
			i++
			tail, _ = strconv.Atoi(args[i])
		case strings.HasPrefix(a, "-"):
			continue
		default:
			if name == "" {
				name = a
			}
		}
	}
	if name == "" {
		return "", fmt.Errorf("pod name required")
	}
	op := k8s.Operation{JobID: "ckj-lablocal00000000000000000004", ClusterID: clusterID, Action: k8s.ActionLogs, Spec: k8s.Spec{ID: clusterID}, Namespace: ns, Name: name, Tail: tail}
	res := m.logs(context.Background(), op)
	if res.State != "SUCCEEDED" {
		return "", fmt.Errorf("%s", res.Error)
	}
	var inv k8s.Inventory
	_ = jsonUnmarshalInventory(res.Data, &inv)
	if inv.Logs == "" {
		return "(empty)\n", nil
	}
	if !strings.HasSuffix(inv.Logs, "\n") {
		return inv.Logs + "\n", nil
	}
	return inv.Logs, nil
}

func (m *Manager) kubectlScale(clusterID string, args []string) (string, error) {
	ns := "default"
	replicas := -1
	var target string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-n" || a == "--namespace":
			if i+1 < len(args) {
				i++
				ns = args[i]
			}
		case strings.HasPrefix(a, "--replicas="):
			replicas, _ = strconv.Atoi(strings.TrimPrefix(a, "--replicas="))
		case a == "--replicas" && i+1 < len(args):
			i++
			replicas, _ = strconv.Atoi(args[i])
		case strings.HasPrefix(a, "-"):
			continue
		default:
			if target == "" {
				target = a
			}
		}
	}
	if target == "" || replicas < 0 {
		return "", fmt.Errorf("usage: kubectl scale deploy/NAME --replicas=N [-n NS]")
	}
	kind, name := splitKindName(target, "deployment")
	kind = singularKind(kind)
	op := k8s.Operation{JobID: "ckj-lablocal00000000000000000005", ClusterID: clusterID, Action: k8s.ActionScale, Spec: k8s.Spec{ID: clusterID}, Kind: kind, Name: name, Namespace: ns, Replicas: replicas}
	res := m.fakeScale(op)
	if res.State != "SUCCEEDED" {
		return "", fmt.Errorf("%s", res.Error)
	}
	return fmt.Sprintf("%s/%s scaled\n", strings.ToLower(kind), name), nil
}

func (m *Manager) kubectlRollout(clusterID string, args []string) (string, error) {
	if len(args) < 2 || strings.ToLower(args[0]) != "restart" {
		return "", fmt.Errorf("usage: kubectl rollout restart deploy/NAME [-n NS]")
	}
	ns := "default"
	var target string
	for i := 1; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-n" || a == "--namespace":
			if i+1 < len(args) {
				i++
				ns = args[i]
			}
		case strings.HasPrefix(a, "-"):
			continue
		default:
			if target == "" {
				target = a
			}
		}
	}
	kind, name := splitKindName(target, "deployment")
	kind = singularKind(kind)
	op := k8s.Operation{JobID: "ckj-lablocal00000000000000000006", ClusterID: clusterID, Action: k8s.ActionRestart, Spec: k8s.Spec{ID: clusterID}, Kind: kind, Name: name, Namespace: ns}
	res := m.restart(context.Background(), op)
	if res.State != "SUCCEEDED" {
		return "", fmt.Errorf("%s", res.Error)
	}
	return fmt.Sprintf("restarted %s/%s\n", strings.ToLower(kind), name), nil
}

func (m *Manager) kubectlCreate(clusterID string, args []string, stdin string) (string, error) {
	if hasFlag(args, "-f", "--filename") {
		return m.kubectlApply(clusterID, args, stdin)
	}
	if len(args) >= 2 && (args[0] == "namespace" || args[0] == "ns") {
		name := args[1]
		yaml := fmt.Sprintf("apiVersion: v1\nkind: Namespace\nmetadata:\n  name: %s\n", name)
		return m.kubectlApply(clusterID, []string{"-f", "-"}, yaml)
	}
	return "", fmt.Errorf("cks lab: use kubectl create -f FILE or kubectl create namespace NAME")
}

func loadKubectlYAML(args []string, stdin string) (string, error) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-f" || a == "--filename" {
			if i+1 >= len(args) {
				return "", fmt.Errorf("missing file after %s", a)
			}
			path := args[i+1]
			if path == "-" {
				if strings.TrimSpace(stdin) == "" {
					return "", fmt.Errorf("no YAML on stdin")
				}
				return stdin, nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return "", err
			}
			return string(raw), nil
		}
		if strings.HasPrefix(a, "-f=") || strings.HasPrefix(a, "--filename=") {
			path := strings.SplitN(a, "=", 2)[1]
			if path == "-" {
				return stdin, nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return "", err
			}
			return string(raw), nil
		}
	}
	return "", fmt.Errorf("must provide -f FILE or -f -")
}

func parseKubectlGetArgs(args []string) (ns string, allNS bool, resource, name string, err error) {
	ns = "default"
	var positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-A" || a == "--all-namespaces":
			allNS = true
		case a == "-n" || a == "--namespace":
			if i+1 < len(args) {
				i++
				ns = args[i]
			}
		case strings.HasPrefix(a, "-n=") || strings.HasPrefix(a, "--namespace="):
			ns = strings.SplitN(a, "=", 2)[1]
		case a == "-o" || a == "--output" || strings.HasPrefix(a, "-o=") || strings.HasPrefix(a, "--output="):
			if a == "-o" || a == "--output" {
				i++
			}
			// lab tables only; ignore output format
		case strings.HasPrefix(a, "-"):
			continue
		default:
			positional = append(positional, a)
		}
	}
	if len(positional) >= 1 {
		resource = positional[0]
	}
	if len(positional) >= 2 {
		name = positional[1]
	}
	return ns, allNS, resource, name, nil
}

func splitResourceTypes(resource string) []string {
	if strings.EqualFold(resource, "all") {
		return []string{"pods", "services", "deployments", "replicasets", "statefulsets", "daemonsets", "jobs", "cronjobs"}
	}
	parts := strings.Split(resource, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func normalizeResource(resource string) string {
	r := strings.ToLower(strings.TrimSpace(resource))
	r = strings.Split(r, ".")[0]
	switch r {
	case "po", "pod", "pods":
		return "pods"
	case "deploy", "deployment", "deployments":
		return "deployments"
	case "sts", "statefulset", "statefulsets":
		return "statefulsets"
	case "ds", "daemonset", "daemonsets":
		return "daemonsets"
	case "rs", "replicaset", "replicasets":
		return "replicasets"
	case "svc", "service", "services":
		return "services"
	case "ing", "ingress", "ingresses":
		return "ingresses"
	case "ns", "namespace", "namespaces":
		return "namespaces"
	case "cm", "configmap", "configmaps":
		return "configmaps"
	case "secret", "secrets":
		return "secrets"
	case "pvc", "persistentvolumeclaim", "persistentvolumeclaims":
		return "persistentvolumeclaims"
	case "pv", "persistentvolume", "persistentvolumes":
		return "persistentvolumes"
	case "sa", "serviceaccount", "serviceaccounts":
		return "serviceaccounts"
	case "job", "jobs":
		return "jobs"
	case "cj", "cronjob", "cronjobs":
		return "cronjobs"
	case "hpa", "horizontalpodautoscaler", "horizontalpodautoscalers":
		return "hpa"
	case "netpol", "networkpolicy", "networkpolicies":
		return "networkpolicies"
	case "no", "node", "nodes":
		return "nodes"
	default:
		return r
	}
}

func formatInventoryGet(inv k8s.Inventory, resource, name, ns string, allNS bool, nodes []string) (string, error) {
	res := normalizeResource(resource)
	matchNS := func(itemNS string) bool {
		if allNS || res == "namespaces" || res == "nodes" || res == "persistentvolumes" {
			return true
		}
		if itemNS == "" {
			itemNS = "default"
		}
		return itemNS == ns
	}
	matchName := func(itemName string) bool {
		return name == "" || itemName == name
	}

	switch res {
	case "pods":
		var b strings.Builder
		if allNS {
			b.WriteString("NAMESPACE\tNAME\tREADY\tSTATUS\tRESTARTS\tNODE\n")
		} else {
			b.WriteString("NAME\tREADY\tSTATUS\tRESTARTS\tNODE\n")
		}
		n := 0
		for _, p := range inv.Pods {
			if !matchNS(p.Namespace) || !matchName(p.Name) {
				continue
			}
			n++
			ready := "1/1"
			if p.Phase != "Running" {
				ready = "0/1"
			}
			if allNS {
				fmt.Fprintf(&b, "%s\t%s\t%s\t%s\t%d\t%s\n", p.Namespace, p.Name, ready, p.Phase, p.Restarts, p.Node)
			} else {
				fmt.Fprintf(&b, "%s\t%s\t%s\t%d\t%s\n", p.Name, ready, p.Phase, p.Restarts, p.Node)
			}
		}
		if n == 0 {
			return "No resources found\n", nil
		}
		return b.String(), nil
	case "namespaces":
		var b strings.Builder
		b.WriteString("NAME\tSTATUS\tAGE\n")
		n := 0
		for _, item := range inv.Namespaces {
			if !matchName(item) {
				continue
			}
			n++
			fmt.Fprintf(&b, "%s\tActive\tlab\n", item)
		}
		if n == 0 {
			return "No resources found\n", nil
		}
		return b.String(), nil
	case "nodes":
		var b strings.Builder
		b.WriteString("NAME\tSTATUS\tROLES\tAGE\tVERSION\n")
		for _, node := range nodes {
			if !matchName(node) {
				continue
			}
			fmt.Fprintf(&b, "%s\tReady\tcontrol-plane\tlab\tv1.31.4\n", node)
		}
		return b.String(), nil
	default:
		list := workloadsFor(inv, res)
		if list == nil && res != "deployments" && res != "services" {
			return "", fmt.Errorf("the server doesn't have a resource type %q", resource)
		}
		var b strings.Builder
		if allNS {
			b.WriteString("NAMESPACE\tNAME\tREADY\tAGE\n")
		} else {
			b.WriteString("NAME\tREADY\tAGE\n")
		}
		n := 0
		for _, w := range list {
			if !matchNS(w.Namespace) || !matchName(w.Name) {
				continue
			}
			n++
			ready := fmt.Sprintf("%d/%d", w.Ready, w.Replicas)
			if w.Replicas == 0 && w.Ready == 0 {
				ready = "1/1"
			}
			if allNS {
				fmt.Fprintf(&b, "%s\t%s\t%s\tlab\n", w.Namespace, w.Name, ready)
			} else {
				fmt.Fprintf(&b, "%s\t%s\tlab\n", w.Name, ready)
			}
		}
		if n == 0 {
			return "No resources found\n", nil
		}
		return b.String(), nil
	}
}

func workloadsFor(inv k8s.Inventory, res string) []k8s.Workload {
	switch res {
	case "deployments":
		return inv.Deployments
	case "statefulsets":
		return inv.StatefulSets
	case "daemonsets":
		return inv.DaemonSets
	case "replicasets":
		return inv.ReplicaSets
	case "services":
		return inv.Services
	case "ingresses":
		return inv.Ingresses
	case "configmaps":
		return inv.ConfigMaps
	case "secrets":
		return inv.Secrets
	case "persistentvolumeclaims":
		return inv.PersistentVolumeClaims
	case "persistentvolumes":
		return inv.PersistentVolumes
	case "serviceaccounts":
		return inv.ServiceAccounts
	case "jobs":
		return inv.Jobs
	case "cronjobs":
		return inv.CronJobs
	case "hpa":
		return inv.HPA
	case "networkpolicies":
		return inv.NetworkPolicies
	default:
		return nil
	}
}

func formatInventoryDescribe(inv k8s.Inventory, resource, name, ns string) string {
	res := normalizeResource(resource)
	var b strings.Builder
	fmt.Fprintf(&b, "Name:\t\t%s\nNamespace:\t%s\nKind:\t\t%s\n", name, ns, res)
	switch res {
	case "pods":
		for _, p := range inv.Pods {
			if p.Name == name && (ns == "" || p.Namespace == ns) {
				fmt.Fprintf(&b, "Status:\t\t%s\nNode:\t\t%s\nRestarts:\t%d\n", p.Phase, p.Node, p.Restarts)
				return b.String()
			}
		}
	default:
		for _, w := range workloadsFor(inv, res) {
			if w.Name == name && (ns == "" || w.Namespace == ns || w.Namespace == "") {
				fmt.Fprintf(&b, "Replicas:\t%d\nReady:\t\t%d\nImage:\t\t%s\nType:\t\t%s\nURL:\t\t%s\n", w.Replicas, w.Ready, w.Image, w.Type, w.URL)
				return b.String()
			}
		}
	}
	fmt.Fprintf(&b, "Error:\t\tnot found\n")
	return b.String()
}

func splitKindName(target, defKind string) (kind, name string) {
	target = strings.TrimSpace(target)
	if i := strings.IndexByte(target, '/'); i >= 0 {
		return target[:i], target[i+1:]
	}
	return defKind, target
}

func singularKind(resource string) string {
	switch normalizeResource(resource) {
	case "pods":
		return "pod"
	case "deployments":
		return "deployment"
	case "statefulsets":
		return "statefulset"
	case "daemonsets":
		return "daemonset"
	case "replicasets":
		return "replicaset"
	case "services":
		return "service"
	case "ingresses":
		return "ingress"
	case "namespaces":
		return "namespace"
	case "configmaps":
		return "configmap"
	case "secrets":
		return "secret"
	case "persistentvolumeclaims":
		return "persistentvolumeclaim"
	case "persistentvolumes":
		return "persistentvolume"
	case "serviceaccounts":
		return "serviceaccount"
	case "jobs":
		return "job"
	case "cronjobs":
		return "cronjob"
	case "hpa":
		return "horizontalpodautoscaler"
	case "networkpolicies":
		return "networkpolicy"
	default:
		return strings.ToLower(strings.TrimSpace(resource))
	}
}

func hasFlag(args []string, flags ...string) bool {
	set := map[string]bool{}
	for _, f := range flags {
		set[f] = true
	}
	for _, a := range args {
		if set[a] {
			return true
		}
		for _, f := range flags {
			if strings.HasPrefix(a, f+"=") {
				return true
			}
		}
	}
	return false
}

func jsonUnmarshalInventory(data []byte, inv *k8s.Inventory) error {
	if len(data) == 0 {
		return nil
	}
	return json.Unmarshal(data, inv)
}

// ShellSockPath is the unix socket used by lab kubectl.
func (m *Manager) ShellSockPath() string {
	return filepath.Join(m.Root, "shell.sock")
}
