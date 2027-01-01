# The image SPEC 31's integration scenario runs in, once per Linux tier 1
# distribution and architecture (plan.md item 36, step 2; DIVERGENCE
# 5.1011).
#
# # What is in it, and what is not
#
# Neither Go nor the source. integration.yml builds the three programs
# once per architecture on the runner, with the release's flags, and
# compiles the test with `go test -c`; the container gets those through a
# read-only mount and HALOSTAT_INTEGRATION_BIN. So what differs between
# cells is the distribution's userland and nothing else, which is the
# thing the matrix exists to vary: the programs are static and identical
# in every cell of one architecture.
#
# What the scenario needs at run time, read out of the code rather than
# guessed (internal/integration, internal/sshexec):
#
#   sshd          the agentless step's target; it skips without one
#   ssh-keygen    the throwaway host and client keys
#   ssh, scp      what `halostat-hub ssh` runs (sshexec.go)
#   sh, coreutils on the target, through sshd: mkdir, chmod, mv, rm,
#                 cut, sha256sum. Every base below has them already.
#   an account    with a passwd entry: the step reads it with
#                 os/user and writes it into sshd's AllowUsers, and ssh
#                 refuses to run for a uid with no entry
#
# Nothing needs root, so the image ends on an ordinary account and the
# scenario runs as it; that is also the account the agentless step logs
# in as, through an sshd that account started.
#
# # One file for every distribution
#
# Chosen by BASE, as fleet-rpm/Dockerfile.el is. The default is one of
# the cells so that the file builds alone; integration.yml gives the
# rest, each pinned by its multi-arch index digest, which
# internal/buildpolicy holds there as it holds this line.
ARG BASE=ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
FROM ${BASE}

# apt for Debian and Ubuntu; dnf for Rocky, Alma, UBI and Amazon Linux
# 2023. shadow-utils is named because Amazon Linux's container image does
# not carry useradd; elsewhere it is already installed and this is a
# no-op. The last line fails the build, rather than the scenario, when a
# package did not bring what the step will look for.
RUN set -e; \
    if command -v apt-get >/dev/null 2>&1; then \
        apt-get update -q; \
        DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends openssh-server openssh-client; \
        rm -rf /var/lib/apt/lists/*; \
    elif command -v dnf >/dev/null 2>&1; then \
        dnf -y install openssh-server openssh-clients shadow-utils; \
        dnf clean all; \
    else \
        echo "this image has neither apt-get nor dnf; integration/Dockerfile does not know how to provision it" >&2; \
        exit 1; \
    fi; \
    useradd -m -U -s /bin/sh integration; \
    for tool in /usr/sbin/sshd ssh ssh-keygen scp sha256sum cut; do command -v "$tool" >/dev/null; done

COPY prove.sh /usr/local/bin/prove.sh
RUN chmod 0755 /usr/local/bin/prove.sh

USER integration
WORKDIR /home/integration
