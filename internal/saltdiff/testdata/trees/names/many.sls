make_dirs:
  file.directory:
    - names:
      - /tmp/halostat-diff-a
      - /tmp/halostat-diff-b
      - /tmp/halostat-diff-c
    - mode: '0755'

ordered_last:
  cmd.run:
    - name: echo last
    - order: last

ordered_first:
  cmd.run:
    - name: echo first
    - order: first

per_name_arguments:
  file.managed:
    - user: root
    - names:
      - /tmp/halostat-diff-first:
        - contents: first file
      - /tmp/halostat-diff-second:
        - contents: second file
        - mode: '0600'
