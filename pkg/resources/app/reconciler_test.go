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
	// TODO: check created resources
	if err := r.Reconcile(context.TODO(), testLogger, cluster); err != nil {
		t.Error("Expected reconcile to complete successfully")
	}
}

func TestGrafanaSidecarDoesNotReceiveServiceAccountToken(t *testing.T) {
	cluster := newCluster(t)
	deploy := newAppDeploymentForCR(cluster)
	podSpec := deploy.Spec.Template.Spec

	if podSpec.AutomountServiceAccountToken == nil || *podSpec.AutomountServiceAccountToken {
		t.Fatal("expected AutomountServiceAccountToken to be explicitly false on app PodSpec")
	}

	const saMountPath = "/var/run/secrets/kubernetes.io/serviceaccount"
	var foundApp, foundGrafana, appHasToken bool
	for _, c := range podSpec.Containers {
		switch c.Name {
		case "app":
			foundApp = true
			for _, vm := range c.VolumeMounts {
				if vm.Name == "kube-api-access" && vm.MountPath == saMountPath && vm.ReadOnly {
					appHasToken = true
				}
			}
		case "grafana":
			foundGrafana = true
			for _, vm := range c.VolumeMounts {
				if vm.Name == "kube-api-access" || vm.MountPath == saMountPath {
					t.Fatalf("grafana sidecar must not mount ServiceAccount token, found mount %+v", vm)
				}
			}
		}
	}
	if !foundApp || !appHasToken {
		t.Fatalf("expected app container to mount projected ServiceAccount token at %s", saMountPath)
	}
	if !foundGrafana {
		t.Fatal("expected grafana sidecar container to be present when Grafana is enabled")
	}

	// Verify the projected volume includes token, CA cert, and namespace sources.
	var hasToken, hasCA, hasNamespace bool
	for _, v := range podSpec.Volumes {
		if v.Name != "kube-api-access" || v.Projected == nil {
			continue
		}
		for _, src := range v.Projected.Sources {
			if src.ServiceAccountToken != nil && src.ServiceAccountToken.Path == "token" {
				hasToken = true
			}
			if src.ConfigMap != nil && src.ConfigMap.Name == "kube-root-ca.crt" {
				hasCA = true
			}
			if src.DownwardAPI != nil {
				for _, item := range src.DownwardAPI.Items {
					if item.Path == "namespace" && item.FieldRef != nil && item.FieldRef.FieldPath == "metadata.namespace" {
						hasNamespace = true
					}
				}
			}
		}
	}
	if !hasToken || !hasCA || !hasNamespace {
		t.Fatalf("expected kube-api-access projected volume to contain token=%v, ca=%v, namespace=%v", hasToken, hasCA, hasNamespace)
	}

	// When Grafana is disabled, preserve default Kubernetes ServiceAccount token mounting.
	cluster.Spec.Metrics.Grafana.Enabled = false
	noGrafanaDeploy := newAppDeploymentForCR(cluster)
	if noGrafanaDeploy.Spec.Template.Spec.AutomountServiceAccountToken != nil {
		t.Fatalf("expected AutomountServiceAccountToken to be unset when Grafana is disabled")
	}
}
