function __zrex_complete
    set -l tokens (commandline -opc)
    set -l current (commandline -ct)
    set -l candidates ($tokens[1] __complete "$current" $tokens[2..-1] 2>/dev/null)
    for candidate in $candidates
        printf '%s\n' $candidate
    end
end

function __zrex_using_forward
    __fish_seen_subcommand_from forward fwd
end

function __zrex_using_forward_subcmd
    set -l subcmd $argv[1]
    __zrex_using_forward; and __fish_seen_subcommand_from $subcmd
end

function __zrex_needs_forward_subcmd
    __zrex_using_forward; and not __fish_seen_subcommand_from new open share ssh-agent ls close
end

# Dynamic completion for top-level commands, servers, sessions, windows, blocks, and `forward close` IDs.
complete -c zrex -f -n 'not __zrex_using_forward' -a '(__zrex_complete)'

# `forward` / `fwd` subcommands
complete -c zrex -f -n __zrex_needs_forward_subcmd -a new -d 'Create one or more local or remote forwards'
complete -c zrex -f -n __zrex_needs_forward_subcmd -a open -d 'Forward a remote port or URL and open it locally'
complete -c zrex -f -n __zrex_needs_forward_subcmd -a share -d 'Expose a local port or URL on the remote server'
complete -c zrex -f -n __zrex_needs_forward_subcmd -a ssh-agent -d 'Forward the local SSH agent to a remote session'
complete -c zrex -f -n __zrex_needs_forward_subcmd -a ls -d 'List active forwards'
complete -c zrex -f -n __zrex_needs_forward_subcmd -a close -d 'Close one or more active or orphaned forwards'

# Shared forward flags: -S/--server, -s/--session, -h/--help, -V/--version
complete -c zrex -f -n __zrex_using_forward -s S -l server -r -a '(__zrex_complete)' -d 'Target server name or address'
complete -c zrex -f -n '__zrex_using_forward; and not __zrex_needs_forward_subcmd' -s s -l session -r -a '(__zrex_complete)' -d 'Target session selector'
complete -c zrex -f -n __zrex_using_forward -s h -l help -d 'Show help'
complete -c zrex -f -n __zrex_using_forward -s V -l version -d 'Show version'

# `forward new` flags: -L/--local, -R/--remote, -v/--verbose
complete -c zrex -f -n '__zrex_using_forward_subcmd new' -s L -l local -r -d 'Local forward spec ([bind:]port:host:port or path:path)'
complete -c zrex -f -n '__zrex_using_forward_subcmd new' -s R -l remote -r -d 'Remote forward spec ([bind:]port:host:port or path:path)'
complete -c zrex -f -n '__zrex_using_forward_subcmd new' -s v -l verbose -d 'Verbose connection logging'

# `forward open` flags: -b/--bind, -p/--port, --url-only
complete -c zrex -f -n '__zrex_using_forward_subcmd open' -s b -l bind -r -d 'Local bind address'
complete -c zrex -f -n '__zrex_using_forward_subcmd open' -s p -l port -r -d 'Local TCP port'
complete -c zrex -f -n '__zrex_using_forward_subcmd open' -l url-only -d 'Print rewritten URL without launching browser'

# `forward share` flags: -b/--bind, -p/--port
complete -c zrex -f -n '__zrex_using_forward_subcmd share' -s b -l bind -r -d 'Remote bind address'
complete -c zrex -f -n '__zrex_using_forward_subcmd share' -s p -l port -r -d 'Remote TCP port'

# `forward ssh-agent` flags: --agent
complete -c zrex -n '__zrex_using_forward_subcmd ssh-agent' -l agent -r -d 'Local SSH agent socket path'

# `forward ls` flags: -A/--all, --json, -q/--quiet, --short
complete -c zrex -f -n '__zrex_using_forward_subcmd ls' -s A -l all -d 'List forwards across all sessions'
complete -c zrex -f -n '__zrex_using_forward_subcmd ls' -l json -d 'Output forwards as JSON'
complete -c zrex -f -n '__zrex_using_forward_subcmd ls' -s q -l quiet -d 'Print only forward IDs'
complete -c zrex -f -n '__zrex_using_forward_subcmd ls' -l short -d 'Show short 6-character IDs'
complete -c zrex -f -n '__zrex_using_forward_subcmd ls' -l short=false -d 'Show full forward IDs'

# `forward close` flags: --orphaned, --all (and dynamic forward ID completion)
complete -c zrex -f -n '__zrex_using_forward_subcmd close' -l orphaned -d 'Close all orphaned forwards'
complete -c zrex -f -n '__zrex_using_forward_subcmd close' -l all -d 'Close all forwards'
complete -c zrex -f -n '__zrex_using_forward_subcmd close' -a '(__zrex_complete)'
