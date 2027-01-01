#!/bin/sh
# The driver of the Windows lab (README.md beside this). Run from the
# repository root, normally through the Makefile's winlab-* targets.
#
#	lab.sh up          raise the lab (bills from here)
#	lab.sh build       cross-build what the hosts run, as a release does, and stage it
#	lab.sh wait        block until every host's agent has reported in
#	lab.sh run [break] run the scenario on the hub host; "reactor" breaks it on purpose
#	lab.sh exec NAME F  run script F on host NAME through its agent, and print what it printed
#	lab.sh down        destroy everything
#	lab.sh check       list whatever is still tagged Project=halostat-windows-lab
#
# Every AWS call goes through the profile in AWS_PROFILE. The shell this was
# written in exported a dead static key, which overrides any profile, so the
# static variables are dropped whenever a profile is named.
set -eu

dir=contrib/tofu/windows-lab
work=${WINLAB_WORK:-/tmp/halostat-windows-lab}
tofu=${TOFU:-tofu}
owner=${WINLAB_OWNER:-$(id -un)}

if [ -n "${AWS_PROFILE:-}" ]; then
	unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
	# The aws CLI resolves an SSO profile with no sso_role_name that the
	# provider's SDK refuses ("RoleName must be supplied"), which is how the
	# first run's profile was written. So the CLI's temporary credentials are
	# handed to tofu in this process's environment: never printed, never on
	# disk, gone when the script ends.
	eval "$(aws configure export-credentials --format env)"
	unset AWS_PROFILE
fi
[ -f "$dir/main.tf" ] || { echo "run lab.sh from the repository root" >&2; exit 2; }
mkdir -p "$work"

out() { "$tofu" -chdir="$dir" output -raw "$1"; }
outjson() { "$tofu" -chdir="$dir" output -json "$1"; }

# post NAME FILE: give the host's agent FILE as its next command and
# print the output once it has run. Exits with the command's status.
post() {
	name=$1 file=$2 within=${3:-3600}
	bucket=$(out bucket)
	ext=sh
	case $name in win*) ext=ps1 ;; esac
	n=$(aws s3 ls "s3://$bucket/cmd/$name/" 2>/dev/null | wc -l | tr -d ' ')
	n=$((n + 1))
	aws s3 cp --quiet "$file" "s3://$bucket/cmd/$name/$n.$ext"
	echo "posted $file to $name as command $n; waiting up to ${within}s" >&2
	result="$work/$name-$n.txt"
	waited=0
	until aws s3 cp --quiet "s3://$bucket/out/$name/$n.txt" "$result" 2>/dev/null; do
		[ "$waited" -lt "$within" ] || { echo "$name did not answer command $n within ${within}s" >&2; return 124; }
		sleep 5
		waited=$((waited + 5))
	done
	tail -n +2 "$result"
	status=$(head -1 "$result" | sed 's/^exit=//')
	echo "$name: command $n exited $status (output kept in $result)" >&2
	return "$status"
}

case ${1:-} in
up)
	"$tofu" -chdir="$dir" init -input=false >/dev/null
	"$tofu" -chdir="$dir" apply -input=false -auto-approve -var "owner=$owner"
	echo "REMEMBER: 'lab.sh down' when finished; the lab bills until then." >&2
	;;
build)
	# The release's own recipe (Makefile `cross`: vendored, offline, cgo off,
	# -trimpath, stamped), narrowed to the two platforms the lab runs, and the
	# scenario's test binary built in the same environment, as
	# integration.yml builds it.
	make cross TARGETS="linux/amd64 windows/amd64"
	mkdir -p "$work/bin"
	for b in halostat-hub halostat-api halostat-node; do cp "dist/$b-linux-amd64" "$work/bin/$b"; done
	cp dist/halostat-node-windows-amd64.exe "$work/bin/halostat-node.exe"
	env CGO_ENABLED=0 GOFLAGS=-mod=vendor GOPROXY=off GOOS=linux GOARCH=amd64 \
		go test -c -trimpath -o "$work/bin/integration.test" ./internal/integration
	aws s3 cp --quiet --recursive "$work/bin" "s3://$(out bucket)/bin"
	(cd "$work/bin" && sha256sum * 2>/dev/null || sha256 -r *)
	"$work/bin/halostat-node" version 2>/dev/null || true
	;;
wait)
	bucket=$(out bucket)
	names="hub $(outjson nodes | jq -r 'keys[]')"
	for name in $names; do
		waited=0
		until aws s3 cp --quiet "s3://$bucket/alive/$name.txt" "$work/alive-$name.txt" 2>/dev/null; do
			[ "$waited" -lt 1800 ] || { echo "$name's agent has not reported in after 30 minutes" >&2; exit 1; }
			sleep 10
			waited=$((waited + 10))
		done
		echo "== $name"; grep -E '^(booted|caption|version|build|PRETTY_NAME)=' "$work/alive-$name.txt" || cat "$work/alive-$name.txt"
	done
	;;
run)
	mailbox=$(out mailbox)
	nodes=$(outjson nodes | jq -r 'to_entries | map("\(.key)=\(.value.platform)") | join(",")')
	hub_ip=$(outjson hub | jq -r .private_ip)
	script="$work/run-hub.sh"
	{
		echo "set -e"
		echo "mkdir -p /opt/halostat-lab/bin"
		for b in halostat-hub halostat-api halostat-node integration.test; do
			echo "curl -sf -o /opt/halostat-lab/bin/$b '$mailbox/bin/$b'"
			echo "chmod 755 /opt/halostat-lab/bin/$b"
		done
		echo "export HALOSTAT_INTEGRATION_BIN=/opt/halostat-lab/bin"
		echo "export HALOSTAT_WINDOWS_LAB_MAILBOX='$mailbox'"
		echo "export HALOSTAT_WINDOWS_LAB_HUB_IP='$hub_ip'"
		echo "export HALOSTAT_WINDOWS_LAB_NODES='$nodes'"
		echo "export HALOSTAT_WINDOWS_LAB_BREAK='${2:-}'"
		echo "/opt/halostat-lab/bin/halostat-hub version"
		echo "exec /opt/halostat-lab/bin/integration.test -test.count=1 -test.v -test.timeout=45m \\"
		echo "  -test.run '^TestWindowsNodesJoinAHubOnAnotherHost\$'"
	} >"$script"
	post hub "$script" 3000
	;;
exec)
	[ $# -eq 3 ] || { echo "usage: lab.sh exec NAME FILE" >&2; exit 2; }
	post "$2" "$3" 600
	;;
down)
	"$tofu" -chdir="$dir" destroy -input=false -auto-approve -var "owner=$owner"
	;;
check)
	# Everything this lab makes carries the tag; the IAM and key pair lines
	# are there because a lab that made them would have to be checked for
	# them, and this one makes neither.
	r=${AWS_REGION:-us-west-2}
	tag=Name=tag:Project,Values=halostat-windows-lab
	echo "instances:";       aws ec2 describe-instances --region "$r" --filters "$tag" Name=instance-state-name,Values=pending,running,stopping,stopped,shutting-down --query 'Reservations[].Instances[].[InstanceId,State.Name]' --output text
	echo "volumes:";         aws ec2 describe-volumes --region "$r" --filters "$tag" --query 'Volumes[].[VolumeId,State]' --output text
	echo "security groups:"; aws ec2 describe-security-groups --region "$r" --filters "$tag" --query 'SecurityGroups[].GroupId' --output text
	echo "vpc endpoints:";   aws ec2 describe-vpc-endpoints --region "$r" --filters "$tag" --query 'VpcEndpoints[?State!=`deleted`].VpcEndpointId' --output text
	echo "vpcs:";            aws ec2 describe-vpcs --region "$r" --filters "$tag" --query 'Vpcs[].VpcId' --output text
	echo "key pairs:";       aws ec2 describe-key-pairs --region "$r" --filters "$tag" --query 'KeyPairs[].KeyName' --output text
	echo "iam roles:";       aws iam list-roles --query 'Roles[?contains(RoleName, `windows-lab`)].RoleName' --output text
	echo "instance profiles:"; aws iam list-instance-profiles --query 'InstanceProfiles[?contains(InstanceProfileName, `windows-lab`)].InstanceProfileName' --output text
	echo "buckets:";         aws s3api list-buckets --query 'Buckets[?starts_with(Name, `halostat-windows-lab-`)].Name' --output text
	echo "tagged (any type):"; aws resourcegroupstaggingapi get-resources --region "$r" --tag-filters Key=Project,Values=halostat-windows-lab --query 'ResourceTagMappingList[].ResourceARN' --output text \
		|| echo "  (this profile may not call tag:GetResources; the lists above are the check)"
	;;
*)
	sed -n '2,13p' "$0" >&2
	exit 2
	;;
esac
