#!/usr/bin/env bash

if [[ $EUID -ne 0 ]]; then
    >&2 echo "Must be run as root"
    exit 1
fi

set -e;

TESTS_DIR="$(dirname "${BASH_SOURCE[0]}")";
DIR="$( cd "$TESTS_DIR" >/dev/null && pwd )"
BPFTRACE_RUNTIME_TEST_EXECUTABLE=${BPFTRACE_EXECUTABLE:-$DIR/../src/bpftrace};
export BPFTRACE_RUNTIME_TEST_EXECUTABLE;
FILTER=

__usage__()
{
    echo -e "
self-tests.sh [-h|--help] [--filter=<PATTERN>]

    -h, --help           show this information.
    --filter=[PATTERN]   only run the tests matching this pattern.
"
    exit "${1-0}"
}

if ! TEMP_ARGS=$(getopt --options h \
                        --long help \
                        --long filter: \
                        --name "${0}" -- "$@")
then
    __usage__ 1 >&2
fi

eval set -- "$TEMP_ARGS"

while true; do
    case $1 in
    --filter)
        shift
        FILTER=$1
        shift
        ;;
    -h | --help)
        shift
        __usage__
        ;;
    --)
        shift
        if [[ $# -ne 0 ]]; then
            echo >&2 "Arguments '$*' following '--' are not supported"
            exit 1
        fi
        break
        ;;
    *)
        __usage__ 1 >&2
        ;;
    esac
done

echo "===================="
echo "bpftrace --info:"
echo "===================="
"${BPFTRACE_RUNTIME_TEST_EXECUTABLE}" --info;

filter_matched_count=0

tmplog=$(mktemp)
# Prevent leftover temporary files caused by abnormal exits.
trap 'rm -f "${tmplog}"' EXIT

# Gather all self-test scripts in alphabetical order.
# We do this in advance to report the test numbers.
mapfile -d '' -t scripts < <(find "$TESTS_DIR"/self -type f -name \*.bt -print0 | sort -z)

green='\033[32m'
red='\033[31m'
nc='\033[0m'

total_tests=0
for script in "${scripts[@]}"; do
    count=$(grep -c '^test:' "${script}" || true)
    total_tests=$(( total_tests + count ))
done
printf "${green}[==========]${nc} Found %d test%s in %d test case%s.\n\n" \
    "${total_tests}" "$([[ ${total_tests} -ne 1 ]] && echo s)" \
    "${#scripts[@]}" "$([[ ${#scripts[@]} -ne 1 ]] && echo s)"

rc=0
failed_scripts=()
for script in "${scripts[@]}"; do
    count=$(grep -c '^test:' "${script}" || true)
    printf "${green}[----------]${nc} Found %d test%s in %s\n" \
        "${count}" "$([[ ${count} -ne 1 ]] && echo s)" "$(basename "${script}")"

    # If the filter matches the file name, run all of its tests.
    # Otherwise, forward the filter to bpftrace to only run the matching probes.
    filter_args=()
    if [[ -n ${FILTER} ]] && ! [[ ${script} =~ ${FILTER} ]]; then
        filter_args=( --probe-filter "${FILTER}" )
    fi

    "${BPFTRACE_RUNTIME_TEST_EXECUTABLE}" --test "${filter_args[@]}" "${script}" | tee "${tmplog}"

    status=${PIPESTATUS[0]}
    if [[ ${status} -ne 0 ]]; then
        if [[ -n ${FILTER} ]] && grep -q "^No probes to attach$" "${tmplog}"; then
                continue
        fi
        rc=${status}
        failed_scripts+=( "$(basename "${script}")" )
        if ! grep -q "tests\? ran\.$" "${tmplog}"; then
            printf "${red}[  FAILED  ]${nc} %s: failed to load (exit status %d)\n\n" \
                "$(basename "${script}")" "${status}"
        fi
    fi

    filter_matched_count=$(( filter_matched_count + 1 ))
done

if [[ ${filter_matched_count} -eq 0 ]] && [[ -n ${FILTER} ]]; then
    echo >&2 "No probes matched filter '${FILTER}'"
    exit 2
fi

if [[ ${#failed_scripts[@]} -ne 0 ]]; then
    printf "${red}[  FAILED  ]${nc} %d test case%s failed:\n" \
        "${#failed_scripts[@]}" "$([[ ${#failed_scripts[@]} -ne 1 ]] && echo s)"
    for failed in "${failed_scripts[@]}"; do
        printf "${red}[  FAILED  ]${nc} %s\n" "${failed}"
    done
fi

exit "${rc}"
