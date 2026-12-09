{{- define "confvault.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "confvault.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "confvault.labels" -}}
app.kubernetes.io/name: {{ include "confvault.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "confvault.selector" -}}
app.kubernetes.io/name: {{ include "confvault.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "confvault.image" -}}
{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}
{{- end -}}

{{- define "confvault.secretName" -}}
{{- .Values.existingSecret | default (include "confvault.fullname" .) -}}
{{- end -}}

{{- define "confvault.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- .Values.serviceAccount.name | default (include "confvault.fullname" .) -}}
{{- else -}}
{{- .Values.serviceAccount.name | default "default" -}}
{{- end -}}
{{- end -}}

{{/* Fail early on missing required settings. */}}
{{- define "confvault.validate" -}}
{{- if not .Values.existingSecret -}}
{{- if not .Values.masterKey -}}
{{- fail "Set masterKey (generate one with `confvault keygen`) or existingSecret." -}}
{{- end -}}
{{- if and .Values.postgresql.enabled (not .Values.postgresql.password) -}}
{{- fail "Set postgresql.password, or postgresql.enabled=false with database.url." -}}
{{- end -}}
{{- if and (not .Values.postgresql.enabled) (not .Values.database.url) -}}
{{- fail "Set database.url, or enable the bundled postgresql." -}}
{{- end -}}
{{- end -}}
{{- if and .Values.tls.enabled (not (has .Values.tls.pq (list "prefer" "require"))) -}}
{{- fail "tls.pq must be prefer or require." -}}
{{- end -}}
{{- if and .Values.config.oidc.issuer (not .Values.config.publicUrl) -}}
{{- fail "Single sign-on needs config.publicUrl (the redirect URL is built from it)." -}}
{{- end -}}
{{- end -}}

{{/* Security context shared by Confvault containers (non-root). */}}
{{- define "confvault.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
runAsNonRoot: true
runAsUser: 65532
runAsGroup: 65532
capabilities:
  drop: [ALL]
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{/* Environment shared by API and workers. */}}
{{- define "confvault.env" -}}
- name: CONFVAULT_DRIVERS_DIR
  value: /data/drivers
- name: CONFVAULT_SOURCES_DIR
  value: /data/sources
- name: RUST_LOG
  value: {{ .Values.config.logLevel | quote }}
{{- with .Values.config.extraEnv }}
{{ toYaml . }}
{{- end }}
{{- end -}}

{{/* Volumes shared by API and workers. */}}
{{- define "confvault.volumes" -}}
- name: drivers
  {{- if .Values.drivers }}
  configMap:
    name: {{ include "confvault.fullname" . }}-drivers
  {{- else }}
  emptyDir: {}
  {{- end }}
- name: sources
  {{- if .Values.sources.existingClaim }}
  persistentVolumeClaim:
    claimName: {{ .Values.sources.existingClaim }}
    readOnly: true
  {{- else if .Values.sources.files }}
  configMap:
    name: {{ include "confvault.fullname" . }}-sources
  {{- else }}
  emptyDir: {}
  {{- end }}
{{- end -}}

{{- define "confvault.volumeMounts" -}}
- name: drivers
  mountPath: /data/drivers
  readOnly: true
- name: sources
  mountPath: /data/sources
  readOnly: true
{{- end -}}

{{/* Roll pods when their secret or files change. */}}
{{- define "confvault.checksums" -}}
checksum/secret: {{ include (print $.Template.BasePath "/secret.yaml") . | sha256sum }}
checksum/files: {{ include (print $.Template.BasePath "/configmaps.yaml") . | sha256sum }}
{{- end -}}

{{/* Secrets as environment variables (optional ones may be absent). */}}
{{- define "confvault.secretEnv" -}}
- name: CONFVAULT_MASTER_KEY
  valueFrom:
    secretKeyRef: { name: {{ include "confvault.secretName" . }}, key: CONFVAULT_MASTER_KEY }
- name: DATABASE_URL
  valueFrom:
    secretKeyRef: { name: {{ include "confvault.secretName" . }}, key: DATABASE_URL }
- name: CONFVAULT_ADMIN_PASSWORD
  valueFrom:
    secretKeyRef: { name: {{ include "confvault.secretName" . }}, key: CONFVAULT_ADMIN_PASSWORD, optional: true }
- name: CONFVAULT_OIDC_CLIENT_SECRET
  valueFrom:
    secretKeyRef: { name: {{ include "confvault.secretName" . }}, key: CONFVAULT_OIDC_CLIENT_SECRET, optional: true }
{{- end -}}
