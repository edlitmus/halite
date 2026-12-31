# Which states each machine applies. Every node manages its own node.yaml;
# the hub host manages the hub and the API as well; the signer signs.
base:
  '*':
    - halostat.node
  'hub.example.com':
    - halostat.hub
    - halostat.api
  'signer.example.com':
    - halostat.signer
