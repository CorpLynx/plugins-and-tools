# Kube Resource Orchestrator (Kro) Deployment

This directory contains the infrastructure-as-code components for deploying and managing Kro on a Kubernetes cluster.

## Overview
Kro simplifies defining complex, multi-resource constructs in Kubernetes by allowing developers to define resource dependencies using `ResourceGraphDefinition`.

## Prerequisites
1. A running Kubernetes cluster.
2. Helm CLI installed.
3. Kubectl configured with credentials for the target cluster.

## Deployment Steps
1. **Install Kro Operator:** Ensure the kro operator itself is deployed into the target namespace (e.g., via Helm).
   \`helm install kro stable/kro-operator --namespace <your-namespace>\`
2. **Configure Values:** Customize the deployment parameters in \`infra/kro/helm/values.yaml\`.
3. **Deploy Graph Definition:** Apply your custom ResourceGraphDefinition instance using kubectl or a dedicated script.

\`kubectl apply -f manifests/MyResourceGraphDefinition.yaml\`