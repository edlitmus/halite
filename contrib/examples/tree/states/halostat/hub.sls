# The hub's configuration and policy, from pillar (halostat:hub), on the
# hub host. halostat-hub reads both once, at startup, and has no reload, so
# a change to either restarts it (docs/operations.md). Nodes reconnect on
# their own; a job in flight carries on, and its returns wait in each
# node's queue until the hub is back.
{%- from "halostat/map.jinja" import halostat with context %}
{%- set hub = pillar['halostat']['hub'] %}

halostat hub configuration:
  file.serialize:
    - name: {{ halostat.conf }}/hub.yaml
    - dataset: {{ hub['config'] | json }}
    - serializer: yaml
    - user: halostat
    - group: {{ halostat.group }}
    - mode: '0640'

halostat hub policy:
  file.serialize:
    - name: {{ halostat.conf }}/policy.yaml
    - dataset: {{ hub['policy'] | json }}
    - serializer: yaml
    - user: halostat
    - group: {{ halostat.group }}
    - mode: '0640'

halostat hub service:
  service.running:
    - name: {{ halostat.service.hub }}
    - enable: true
    - watch:
      - file: halostat hub configuration
      - file: halostat hub policy
