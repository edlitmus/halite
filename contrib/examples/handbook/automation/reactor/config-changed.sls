# Reaction to a watched file changing on a node.
#
# The context is `data`, `tag` and `id`. Nothing else: a reaction has no
# `salt` and no pillar. `data` is the body of the event, plus `id` (the node
# it concerns) and the envelope keys `_tag`, `_stamp` and `_correlation`.
# A filechanges event's body carries `path`, `hash`, `size` and `mode`.
#
# Everything in the body but `id` was written by the node, so it goes on as
# data, never into a command line: a `path` of `x"; id; echo "` in a shell
# line runs `id`. Nor into the YAML as bare text: `yaml_dquote` makes it one
# quoted string, so a path holding a newline cannot add a key, or a
# reaction, of its own. This reaction puts the change on the bus, where it
# is recorded with the principal that sent it, and runs nothing on a node.
{% set node = data['id'] %}

announce_{{ node }}:
  runner.event.send:
    - args:
        tag: halostat/audit/config_changed
        data:
          node: {{ node }}
          path: {{ data['path'] | yaml_dquote }}
