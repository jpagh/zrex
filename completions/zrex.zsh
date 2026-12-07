#compdef zrex

_zrex_dynamic() {
  local candidate value desc
  local -a plain described
  while IFS= read -r candidate; do
    [[ -z $candidate ]] && continue
    if [[ $candidate == *$'\t'* ]]; then
      value="${candidate%%$'\t'*}"
      desc="${candidate#*$'\t'}"
      described+=("${value//:/\\:}:$desc")
    else
      plain+=("$candidate")
    fi
  done < <("${words[1]}" __complete "${words[CURRENT]}" "${(@)words[2,CURRENT-1]}" 2>/dev/null)
  if (( ${#described[@]} )); then
    _describe -t candidates 'candidates' described
  fi
  if (( ${#plain[@]} )); then
    compadd -M 'm:{a-zA-Z}={A-Za-z}' -- "${plain[@]}"
  fi
}

_zrex_forward() {
  local idx=$1
  local prev="${words[CURRENT-1]-}"
  local cur="${words[CURRENT]-}"
  local subcmd=""
  local i=$idx

  while (( i < CURRENT )); do
    case "${words[i]}" in
      -S|--server|-s|--session|-L|--local|-R|--remote|-b|--bind|-p|--port|--agent)
        (( i += 2 ))
        continue
        ;;
      -*)
        (( i++ ))
        continue
        ;;
      *)
        if [[ -z $subcmd ]]; then
          subcmd="${words[i]}"
          break
        fi
        ;;
    esac
    (( i++ ))
  done

  case "$prev" in
    -S|--server|-s|--session)
      _zrex_dynamic
      return
      ;;
    --agent)
      _files
      return
      ;;
    -L|--local|-R|--remote|-b|--bind|-p|--port)
      return
      ;;
  esac

  if [[ -z $subcmd ]]; then
    if [[ $cur == -* ]]; then
      local -a opts=(
        '-S:Target server name or address'
        '--server:Target server name or address'
        '-h:Show help'
        '--help:Show help'
        '-V:Show version'
        '--version:Show version'
      )
      _describe -t options 'forward options' opts
    else
      local -a subcmds=(
        'new:Create one or more local or remote forwards'
        'open:Forward a remote port or URL and open it locally'
        'share:Expose a local port or URL on the remote server'
        'ssh-agent:Forward the local SSH agent to a remote session'
        'ls:List active forwards'
        'close:Close one or more active or orphaned forwards'
      )
      _describe -t commands 'forward subcommands' subcmds
    fi
    return
  fi

  if [[ $cur == -* ]]; then
    local -a opts=(
      '-S:Target server name or address'
      '--server:Target server name or address'
      '-s:Target session selector'
      '--session:Target session selector'
      '-h:Show help'
      '--help:Show help'
      '-V:Show version'
      '--version:Show version'
    )
    case "$subcmd" in
      new)
        opts+=(
          '-L:Local forward spec ([bind:]port:host:port or path:path)'
          '--local:Local forward spec ([bind:]port:host:port or path:path)'
          '-R:Remote forward spec ([bind:]port:host:port or path:path)'
          '--remote:Remote forward spec ([bind:]port:host:port or path:path)'
          '-v:Verbose connection logging'
          '--verbose:Verbose connection logging'
        )
        ;;
      open)
        opts+=(
          '-b:Local bind address'
          '--bind:Local bind address'
          '-p:Local TCP port'
          '--port:Local TCP port'
          '--url-only:Print rewritten URL without launching browser'
        )
        ;;
      share)
        opts+=(
          '-b:Remote bind address'
          '--bind:Remote bind address'
          '-p:Remote TCP port'
          '--port:Remote TCP port'
        )
        ;;
      ssh-agent)
        opts+=('--agent:Local SSH agent socket path')
        ;;
      ls)
        opts+=(
          '-A:List forwards across all sessions'
          '--all:List forwards across all sessions'
          '--json:Output forwards as JSON'
          '-q:Print only forward IDs'
          '--quiet:Print only forward IDs'
          '--short:Show short 6-character IDs'
          '--short=false:Show full block IDs'
        )
        ;;
      close)
        opts+=(
          '--orphaned:Close all orphaned forwards'
          '--all:Close all forwards'
        )
        ;;
    esac
    _describe -t options "forward $subcmd options" opts
    return
  fi

  case "$subcmd" in
    close)
      _zrex_dynamic
      ;;
  esac
}

_zrex() {
  local i=2
  while (( i < CURRENT )); do
    case "${words[i]}" in
      -S|--server|-w|--window|-b|--block|-d|--detach-key|--dir)
        (( i += 2 ))
        continue
        ;;
      --install)
        (( i++ ))
        continue
        ;;
      forward|fwd)
        _zrex_forward $(( i + 1 ))
        return
        ;;
      *)
        break
        ;;
    esac
  done

  _zrex_dynamic
}

if [[ "${funcstack[1]-}" == "_zrex" ]]; then
  _zrex "$@"
else
  compdef _zrex zrex
fi
