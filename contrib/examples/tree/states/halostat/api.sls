# halostat-api's configuration, from pillar (halostat:api), on the hub host.
# A change restarts it: like the hub, it has no reload. Its serving
# certificate is re-read on every handshake and needs no restart; see
# halostat/certs.sls.
{%- from "halostat/map.jinja" import halostat with context %}
{%- set api = pillar['halostat']['api'] %}
{%- set cfg = api['config'] %}
{%- do cfg.update({
      'tls_cert': halostat.conf ~ '/pki/api.crt',
      'tls_key': halostat.conf ~ '/pki/api.key',
    }) %}

halostat api configuration:
  file.serialize:
    - name: {{ halostat.conf }}/api.yaml
    - dataset: {{ cfg | json }}
    - serializer: yaml
    - user: halostat
    - group: {{ halostat.group }}
    - mode: '0640'

halostat api service:
  service.running:
    - name: {{ halostat.service.api }}
    - enable: true
    - watch:
      - file: halostat api configuration
