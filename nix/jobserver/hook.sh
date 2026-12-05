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
    local wanted="${jobserverTokens:-1}"
    local extraWait="${jobserverExtraTokenWait:-60}"
    local token
    [[ "$wanted" =~ ^[1-9][0-9]*$ ]] || wanted=1
    [[ "$extraWait" =~ ^[1-9][0-9]*$ ]] || extraWait=60
    exec {_jobserverFd}<>"$_jobserverNode"
    _jobserverTokens=()
    if IFS= read -r -d '' -n1 -u "$_jobserverFd" token; then
        _jobserverTokens+=("$token")
    fi
    while ((${#_jobserverTokens[@]} > 0 && ${#_jobserverTokens[@]} < wanted)); do
        IFS= read -r -d '' -n1 -t "$extraWait" -u "$_jobserverFd" token || break
        _jobserverTokens+=("$token")
    done
    if ((${#_jobserverTokens[@]} == 0)); then
        echo "jobserverHook: could not get a token, continuing without one"
        exec {_jobserverFd}>&-
        unset _jobserverFd _jobserverTokens
        return 0
    fi
    echo "jobserverHook: holding ${#_jobserverTokens[@]} of $wanted tokens for the builder"
    exitHooks+=(_jobserverRelease)
    failureHooks+=(_jobserverRelease)
}

_jobserverRelease() {
    [[ -n "${_jobserverFd-}" ]] || return 0
    local token
    for token in "${_jobserverTokens[@]}"; do
        if [[ -z "$token" ]]; then
            printf '\0' >&"$_jobserverFd"
        else
            printf '%s' "$token" >&"$_jobserverFd"
        fi
    done
    exec {_jobserverFd}>&-
    unset _jobserverFd _jobserverTokens
}

jobserverSetup
