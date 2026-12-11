{{- define "infracairn.fullname" -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "infracairn.selectorLabels" -}}
app.kubernetes.io/name: {{ .Chart.Name | quote }}
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}

{{- define "infracairn.labels" -}}
{{ include "infracairn.selectorLabels" . }}
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" | quote }}
{{- end -}}

{{- define "infracairn.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "infracairn.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- required "serviceAccount.name is required when serviceAccount.create=false" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "infracairn.image" -}}
{{- $repository := required "image.repository is required" .Values.image.repository -}}
{{- if .Values.image.digest -}}
{{- if not (regexMatch "^sha256:[0-9a-f]{64}$" .Values.image.digest) -}}
{{- fail "image.digest must be an OCI SHA-256 digest" -}}
{{- end -}}
{{- if .Values.image.tag -}}
{{- fail "set either image.digest or image.tag" -}}
{{- end -}}
{{- printf "%s@%s" $repository .Values.image.digest -}}
{{- else if and .Values.image.allowMutableTag .Values.image.tag -}}
{{- printf "%s:%s" $repository .Values.image.tag -}}
{{- else -}}
{{- fail "image.digest is required unless you explicitly opt in to a local image tag" -}}
{{- end -}}
{{- end -}}

{{- define "infracairn.validate" -}}
{{- $v := .Values -}}
{{- if not (regexMatch "^https://[a-zA-Z0-9][a-zA-Z0-9.-]*(:[0-9]{1,5})?$" $v.publicURL) -}}
{{- fail "publicURL must be the canonical HTTPS origin without a path" -}}
{{- end -}}
{{- if not $v.secret.name -}}
{{- fail "secret.name must reference an existing Kubernetes Secret" -}}
{{- end -}}
{{- if not (and $v.secret.databaseURLKey $v.secret.credentialsKey $v.secret.ticketKey) -}}
{{- fail "secret.databaseURLKey, secret.credentialsKey, and secret.ticketKey are required" -}}
{{- end -}}
{{- if and (or $v.githubAppID $v.secret.githubPrivateKey $v.secret.githubWebhookKey $v.secret.githubBindingsKey) (not (and $v.githubAppID $v.secret.githubPrivateKey $v.secret.githubWebhookKey $v.secret.githubBindingsKey)) -}}
{{- fail "GitHub App ingestion requires githubAppID and all three GitHub secret key references" -}}
{{- end -}}
{{- if and $v.secret.recoveryTrustKey (or $v.githubAppID $v.secret.mirrorIntentsKey) -}}
{{- fail "the disconnected recovery profile disables GitHub App ingestion and upstream mirror sync" -}}
{{- end -}}
{{- if le (int $v.replicaCount) 0 -}}
{{- fail "replicaCount must be positive" -}}
{{- end -}}
{{- if eq $v.storage.backend "s3" -}}
{{- if not (and $v.storage.s3.bucket $v.storage.s3.region) -}}
{{- fail "S3 requires storage.s3.bucket and storage.s3.region" -}}
{{- end -}}
{{- if and $v.storage.s3.endpoint (not (hasPrefix "https://" $v.storage.s3.endpoint)) -}}
{{- fail "a custom S3 endpoint must use HTTPS in Kubernetes" -}}
{{- end -}}
{{- if or $v.identity.azureClientID $v.identity.azureTenantID $v.secret.azureConnectionStringKey -}}
{{- fail "Azure identity and connection settings require the azure backend" -}}
{{- end -}}
{{- else if eq $v.storage.backend "azure" -}}
{{- if not $v.storage.azure.container -}}
{{- fail "Azure requires storage.azure.container" -}}
{{- end -}}
{{- if $v.identity.awsRoleArn -}}
{{- fail "identity.awsRoleArn requires the s3 backend" -}}
{{- end -}}
{{- if $v.secret.azureConnectionStringKey -}}
{{- if or $v.storage.azure.endpoint $v.identity.azureClientID $v.identity.azureTenantID -}}
{{- fail "choose either an Azure connection string or an endpoint and federated identity" -}}
{{- end -}}
{{- else -}}
{{- if not (hasPrefix "https://" $v.storage.azure.endpoint) -}}
{{- fail "Azure workload identity requires an HTTPS storage.azure.endpoint" -}}
{{- end -}}
{{- if and $v.serviceAccount.create (not $v.identity.azureClientID) -}}
{{- fail "identity.azureClientID is required for a chart-managed Azure workload identity" -}}
{{- end -}}
{{- end -}}
{{- else -}}
{{- fail "storage.backend must be s3 or azure for this PostgreSQL deployment" -}}
{{- end -}}
{{- if and (not $v.serviceAccount.create) (or $v.identity.awsRoleArn $v.identity.azureClientID $v.identity.azureTenantID $v.serviceAccount.annotations) -}}
{{- fail "configure cloud annotations on the existing ServiceAccount when serviceAccount.create=false" -}}
{{- end -}}
{{- if $v.ingress.enabled -}}
{{- if not (and $v.ingress.host $v.ingress.className $v.ingress.tlsSecretName) -}}
{{- fail "ingress requires host, className and tlsSecretName" -}}
{{- end -}}
{{- if ne $v.publicURL (printf "https://%s" $v.ingress.host) -}}
{{- fail "publicURL must match the TLS ingress hostname" -}}
{{- end -}}
{{- end -}}
{{- end -}}
