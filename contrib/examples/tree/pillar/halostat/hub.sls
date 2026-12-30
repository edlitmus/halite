# The hub host: the hub's and the API's configuration and policy, and
# what the hub host's own node schedules. Only the hub host sees this.
halostat:
  # The hub host runs a node of its own, enrolled to the hub on the same
  # machine. It must not share the hub's pki_dir or state_dir: the hub
  # keeps its CA and its extension cache there, and a node that finds
  # the hub's ca.crt treats it as its pinned CA.
  node:
    # Gives this node pki_dir <config root>/node-pki and its own state
    # directory; states/halostat/node.sls sets both.
    separate_dirs: true
    config:
      hub: localhost
      schedule:
        # The certificates nothing renews by itself: the API's serving
        # certificate and its operator certificate to the hub. The hub's
        # own certificate and every node's renew themselves.
        renew_certificates:
          function: state.apply
          args: [halostat.certs]
          cron: '41 4 * * *'
          splay: 600
          maxrunning: 1

  hub:
    config:
      listen: ':4510'
      certificate_lifetime: 2160h
      enrollment_mode: manual
      file_roots:
        base: [/srv/halostat/states]
      pillar_roots:
        base: [/srv/halostat/pillar]
      extension_require_signature: true
      extension_trust_keys:
        - 'release MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAErqsBTQbTq2Y12H2VeByER/pQCHJbeg3GatdxcHn0Ccmv1+hokz36d/iYRppYalfBFxg+R0LcfAalg2gKzxuxZwQuhUy8kOm/V+Rzx4BfnZlB3fthujmrrUWl0Ednp8dh'
      extension_pins: {}
      log_level: info
      log_format: json

    # policy.yaml. The hub reads it once at startup, so the state that
    # writes it restarts the hub.
    policy:
      roles:
        admin:
          - target: '*'
            functions: ['*']
          - target: '*'
            runners: ['*']
          # A wildcard never grants reading a node's pillar; these are
          # named so the administrator can.
          - target: '*'
            functions: ['pillar.items', 'pillar.raw', 'pillar.get', 'config.get']
          - target: '*'
            runners: ['pillar.show_pillar']
        api-service:
          - runners: ['metrics.show']
          # The API reads the hub's event stream as itself and filters it
          # for each user; the hub holds that read to event.listen.
          - target: '*'
            runners: ['event.listen']
      bindings:
        - principal: 'cert:CN=ed'
          roles: [admin]
        - principal: 'cert:CN=api'
          roles: [api-service]

  api:
    config:
      listen: ':4511'
      hub: localhost
      api_operator: api
      log_level: info
      log_format: json
    # The API's serving certificate is its own, not the enrollment CA's
    # (docs/operations.md, "The API's serving certificate"). These are
    # the names clients reach it by.
    serving_names:
      - api.example.com
      - localhost
    # How long the API's operator certificate to the hub lasts, and how
    # close to expiry halostat.certs replaces it.
    operator_lifetime: 720h
    operator_renew_seconds: 604800   # seven days
