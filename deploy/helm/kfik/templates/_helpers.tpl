{{- define "kfik.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default .Release.Name .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "kfik.image" -}}
{{- if .Values.image.digest -}}
{{ .Values.image.repository }}@{{ .Values.image.digest }}
{{- else -}}
{{ .Values.image.repository }}:{{ .Values.image.tag }}
{{- end -}}
{{- end -}}

{{/* The v1.5.0 Deployment selector is immutable. Keep it for every later
upgrade so Services and disruption budgets still select the outgoing Pods. */}}
{{- define "kfik.selectorLabels" -}}
{{- $legacy := dict "app" .Release.Name -}}
{{- $standard := dict "app.kubernetes.io/name" "kfik" "app.kubernetes.io/instance" .Release.Name -}}
{{- $selector := ternary $legacy $standard (.Values.legacySelector | default false) -}}
{{- if .Release.IsUpgrade -}}
  {{- with lookup "apps/v1" "Deployment" .Release.Namespace .Release.Name -}}
    {{- if deepEqual .spec.selector (dict "matchLabels" $legacy) -}}
      {{- $selector = $legacy -}}
    {{- else if deepEqual .spec.selector (dict "matchLabels" $standard) -}}
      {{- $selector = $standard -}}
    {{- else -}}
      {{- fail "unsupported immutable Kfik Deployment selector" -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- toYaml $selector -}}
{{- end -}}
