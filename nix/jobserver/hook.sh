jobserverSetup() {
    if [[ -n "${dontUseJobserver-}" ]]; then
        return 0
    fi
    local node="${jobserverPath:-/dev/steve}"
    if [[ ! (-c "$node" || -p "$node") || ! -r "$node" || ! -w "$node" ]]; then
        echo "jobserverHook: $node not usable, falling back to -j${NIX_BUILD_CORES:-1}"
        return 0
    fi
    echo "jobserverHook: using jobserver $node"
    _jobserverNode="$node"
    export MAKEFLAGS="${MAKEFLAGS:+$MAKEFLAGS }--jobserver-auth=fifo:$node"
    export CARGO_MAKEFLAGS="$MAKEFLAGS"

    make() { _jobserverRun make "$@"; }
    ninja() { _jobserverRun ninja "$@"; }
    postHooks+=(_jobserverPreferNinja)

    if [[ -n "${jobserverHoldToken-1}" ]]; then
        prePhases+=(jobserverAcquirePhase)
    fi
}

_jobserverRun() {
    local tool="$1"
    shift
    local -a args=()
    while (($#)); do
        case "$1" in
            -j | -l | --jobs | --load-average | --max-load)
                if [[ "${2-}" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then shift; fi
                ;;
            -j* | -l[0-9]* | --jobs=* | --load-average=* | --max-load=*) ;;
            *) args+=("$1") ;;
        esac
        shift
    done
    command "$tool" "${args[@]}"
}

_jobserverPreferNinja() {
    PATH="@jobserverNinja@/bin${PATH:+:$PATH}"
}

jobserverAcquirePhase() {
    [[ -n "${_jobserverNode-}" ]] || return 0
    exec {_jobserverFd}<>"$_jobserverNode"
    if ! IFS= read -r -d '' -n1 -u "$_jobserverFd" _jobserverToken; then
        echo "jobserverHook: could not get a token, continuing without one"
        exec {_jobserverFd}>&-
        unset _jobserverFd _jobserverToken
        return 0
    fi
    echo "jobserverHook: holding one token for the builder"
    exitHooks+=(_jobserverRelease)
    failureHooks+=(_jobserverRelease)
}

_jobserverRelease() {
    [[ -n "${_jobserverFd-}" ]] || return 0
    if [[ -z "${_jobserverToken-}" ]]; then
        printf '\0' >&"$_jobserverFd"
    else
        printf '%s' "$_jobserverToken" >&"$_jobserverFd"
    fi
    exec {_jobserverFd}>&-
    unset _jobserverFd
}

jobserverSetup
