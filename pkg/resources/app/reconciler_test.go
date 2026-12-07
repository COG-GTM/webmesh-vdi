/*
Copyright 2020,2021 Avi Zimmerman

This file is part of kvdi.

kvdi is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

kvdi is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with kvdi.  If not, see <https://www.gnu.org/licenses/>.
*/

package app

import (
	"context"
	"strings"
	"testing"

	appv1 "github.com/kvdi/kvdi/apis/app/v1"
	rbacv1 "github.com/kvdi/kvdi/apis/rbac/v1"
	"github.com/kvdi/kvdi/pkg/util/errors"

	promv1 "github.com/prometheus-operator/prometheus-operator/pkg/apis/monitoring/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	krbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

var testLogger = logf.Log.WithName("test")

func newReconciler(t *testing.T) *Reconciler {
	t.Helper()
	scheme := runtime.NewScheme()
	appv1.AddToScheme(scheme)
	rbacv1.AddToScheme(scheme)
	corev1.AddToScheme(scheme)
	appsv1.AddToScheme(scheme)
	krbacv1.AddToScheme(scheme)
	promv1.AddToScheme(scheme)
	return New(fake.NewFakeClientWithScheme(scheme), scheme)
}

func newCluster(t *testing.T) *appv1.VDICluster {
	t.Helper()
	cluster := &appv1.VDICluster{}
	cluster.Name = "test-cluster"
	cluster.Spec = appv1.VDIClusterSpec{
		Metrics: &appv1.MetricsConfig{
			ServiceMonitor: &appv1.ServiceMonitorConfig{Create: true},
			Prometheus:     &appv1.PrometheusConfig{Create: true},
			Grafana:        &appv1.GrafanaConfig{Enabled: true},
		},
	}
	return cluster
}

// TestReconcile tests the reconcile workflow.
// TODO: need to add ability to wrap hardcoded errors in a requeue error
// for better testing.
func TestReconcile(t *testing.T) {
	r := newReconciler(t)
	cluster := newCluster(t)

	// expect everything to be created except for a deployment requeue
	if err := r.Reconcile(context.TODO(), testLogger, cluster); err == nil {
		t.Fatal("Expected error got nil")
	} else if qerr, ok := errors.IsRequeueError(err); !ok {
		t.Error("Expected requeue error, got:", err)
	} else if !strings.Contains(qerr.Error(), "deployment with wait") {
		t.Error("Expected error from waiting for deployment, got:", err)
	}

	// should keep happening until the deployment is ready
	if err := r.Reconcile(context.TODO(), testLogger, cluster); err == nil {
		t.Fatal("Expected error got nil")
	} else if qerr, ok := errors.IsRequeueError(err); !ok {
		t.Error("Expected requeue error, got:", err)
	} else if !strings.Contains(qerr.Error(), "to be ready") {
		t.Error("Expected error from waiting for deployment, got:", err)
	}

	// update the deployment status
	deployment := &appsv1.Deployment{}
	nn := types.NamespacedName{Name: cluster.GetAppName(), Namespace: cluster.GetCoreNamespace()}
	if err := r.client.Get(context.TODO(), nn, deployment); err != nil {
		t.Fatal(err)
	}
	deployment.Status = appsv1.DeploymentStatus{ReadyReplicas: 1}
	if err := r.client.Status().Update(context.TODO(), deployment); err != nil {
		t.Fatal(err)
	}

	// should finish
	if err := r.Reconcile(context.TODO(), testLogger, cluster); err != nil {
		t.Fatalf("Expected reconcile to complete successfully, got: %v", err)
	}

	// Verify Prometheus uses its own least-privilege ServiceAccount and namespaced Role
	prom := &promv1.Prometheus{}
	promNN := types.NamespacedName{Name: cluster.GetPrometheusName(), Namespace: cluster.GetCoreNamespace()}
	if err := r.client.Get(context.TODO(), promNN, prom); err != nil {
		t.Fatalf("Expected Prometheus CR to be created: %v", err)
	}
	if prom.Spec.ServiceAccountName != cluster.GetPrometheusName() {
		t.Fatalf("Expected Prometheus ServiceAccountName %q, got %q", cluster.GetPrometheusName(), prom.Spec.ServiceAccountName)
	}
	if prom.Spec.ServiceAccountName == cluster.GetAppName() {
		t.Fatalf("Prometheus must not reuse the privileged app server ServiceAccount %q", cluster.GetAppName())
	}

	promSA := &corev1.ServiceAccount{}
	if err := r.client.Get(context.TODO(), promNN, promSA); err != nil {
		t.Fatalf("Expected dedicated Prometheus ServiceAccount to be created: %v", err)
	}

	promRole := &krbacv1.Role{}
	if err := r.client.Get(context.TODO(), promNN, promRole); err != nil {
		t.Fatalf("Expected namespaced Prometheus Role to be created: %v", err)
	}
	if len(promRole.Rules) == 0 {
		t.Fatal("Expected Prometheus Role to define discovery rules")
	}
	requiredResources := map[string]bool{"services": false, "endpoints": false, "pods": false}
	requiredVerbs := map[string]bool{"get": false, "list": false, "watch": false}
	for _, rule := range promRole.Rules {
		for _, res := range rule.Resources {
			if res == "secrets" || res == "configmaps" || res == "vdiroles" {
				t.Fatalf("Prometheus Role must not grant access to %q", res)
			}
			if _, ok := requiredResources[res]; ok {
				requiredResources[res] = true
			}
		}
		for _, verb := range rule.Verbs {
			if verb != "get" && verb != "list" && verb != "watch" {
				t.Fatalf("Prometheus Role must be read-only, found verb %q", verb)
			}
			if _, ok := requiredVerbs[verb]; ok {
				requiredVerbs[verb] = true
			}
		}
	}
	for res, found := range requiredResources {
		if !found {
			t.Fatalf("Expected Prometheus Role to grant discovery access to %q", res)
		}
	}
	for verb, found := range requiredVerbs {
		if !found {
			t.Fatalf("Expected Prometheus Role to grant read-only verb %q", verb)
		}
	}

	promRB := &krbacv1.RoleBinding{}
	if err := r.client.Get(context.TODO(), promNN, promRB); err != nil {
		t.Fatalf("Expected namespaced Prometheus RoleBinding to be created: %v", err)
	}
	if promRB.RoleRef.Kind != "Role" || promRB.RoleRef.Name != cluster.GetPrometheusName() {
		t.Fatalf("Unexpected Prometheus RoleBinding RoleRef: %+v", promRB.RoleRef)
	}
	if len(promRB.Subjects) != 1 ||
		promRB.Subjects[0].Kind != "ServiceAccount" ||
		promRB.Subjects[0].Name != cluster.GetPrometheusName() ||
		promRB.Subjects[0].Namespace != cluster.GetCoreNamespace() {
		t.Fatalf("Unexpected Prometheus RoleBinding Subjects: %+v", promRB.Subjects)
	}
}
