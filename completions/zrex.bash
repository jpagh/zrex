_zrex_forward_flags()
{
    case "$1" in
        new)
            printf '%s\n' -S --server -s --session -L --local -R --remote -v --verbose -h --help -V --version
            ;;
        open)
            printf '%s\n' -S --server -s --session -b --bind -p --port --url-only -h --help -V --version
            ;;
        share)
            printf '%s\n' -S --server -s --session -b --bind -p --port -h --help -V --version
            ;;
        ssh-agent)
            printf '%s\n' -S --server -s --session --agent -h --help -V --version
            ;;
        ls)
            printf '%s\n' -S --server -s --session -A --all --json -q --quiet --short --short=false -h --help -V --version
            ;;
        close)
            printf '%s\n' -S --server -s --session --orphaned --all -h --help -V --version
            ;;
        *)
            printf '%s\n' -S --server -h --help -V --version
            ;;
    esac
}

_zrex_complete()
{
    local candidate word trimmed escaped i last=0
    local current="${COMP_WORDS[COMP_CWORD]}"
    local prev=""
    local quote=""
    local sq="'"
    local rep="'\\''"
    local rest="${COMP_LINE}"
    local -a words prior
    words=()
    prior=()
    COMPREPLY=()

    case $current in
        \"*)
            quote='"'
            current="${current#\"}"
            ;;
        \'*)
            quote="'"
            current="${current#\'}"
            ;;
    esac

    # Bash splits URLs at ':' (and can split them at other word breaks).
    # Join adjacent pieces of finished words using their spacing in COMP_LINE.
    for (( i = 0; i < COMP_CWORD; i++ )); do
        word="${COMP_WORDS[i]}"
        trimmed="${rest#"${rest%%[![:space:]]*}"}"
        if [[ $trimmed != "$word"* ]]; then
            # The line may contain shell syntax outside this command.
            words=("${COMP_WORDS[@]:0:COMP_CWORD}")
            break
        fi
        if (( i == 0 )) || [[ $rest != "$trimmed" ]]; then
            last=${#words[@]}
            words[last]="$word"
        else
            words[last]+="$word"
        fi
        rest="${trimmed#"$word"}"
    done
    for word in "${words[@]:1}"; do
        case $word in
            \"*\"|\'*\') word="${word:1:${#word}-2}" ;;
        esac
        prior+=("$word")
    done

    if (( ${#prior[@]} > 0 )); then
        prev="${prior[${#prior[@]}-1]}"
    fi

    # Detect `forward` / `fwd` subcommand context for static flag/subcommand help
    # while delegating dynamic values (`-S`/`--server`, `-s`/`--session`, `close` IDs)
    # to `zrex __complete`.
    local fwd_idx=-1
    local idx=0
    while (( idx < ${#prior[@]} )); do
        case "${prior[idx]}" in
            -S|--server|-w|--window|-b|--block|-d|--detach-key|--dir)
                (( idx += 2 ))
                continue
                ;;
            --install)
                (( idx++ ))
                continue
                ;;
            forward|fwd)
                fwd_idx=$(( idx + 1 ))
                break
                ;;
            *)
                break
                ;;
        esac
    done

    if (( fwd_idx >= 0 )) && [[ $prev != "-S" && $prev != "--server" && $prev != "-s" && $prev != "--session" ]]; then
        local fwd_subcmd=""
        idx=$fwd_idx
        while (( idx < ${#prior[@]} )); do
            case "${prior[idx]}" in
                -S|--server|-s|--session|-L|--local|-R|--remote|-b|--bind|-p|--port|--agent)
                    (( idx += 2 ))
                    continue
                    ;;
                -*)
                    (( idx++ ))
                    continue
                    ;;
                *)
                    fwd_subcmd="${prior[idx]}"
                    break
                    ;;
            esac
        done

        if [[ -z $fwd_subcmd && $current != -* ]]; then
            while IFS= read -r candidate; do
                [[ $candidate == "$current"* ]] && COMPREPLY+=("$candidate")
            done < <(printf '%s\n' new open share ssh-agent ls close)
            return
        elif [[ $current == -* ]]; then
            while IFS= read -r candidate; do
                [[ $candidate == "$current"* ]] && COMPREPLY+=("$candidate")
            done < <(_zrex_forward_flags "$fwd_subcmd")
            return
        fi
    fi

    while IFS= read -r candidate; do
        candidate="${candidate%%$'\t'*}"
        [ -z "$candidate" ] && continue
        case $quote in
            "'")
                escaped="${candidate//$sq/$rep}"
                COMPREPLY+=("'${escaped}'")
                ;;
            '"')
                escaped="${candidate//\\/\\\\}"
                escaped="${escaped//\"/\\\"}"
                escaped="${escaped//\$/\\\$}"
                escaped="${escaped//\`/\\\`}"
                COMPREPLY+=("\"${escaped}\"")
                ;;
            *)
                printf -v escaped '%q' "$candidate"
                COMPREPLY+=("$escaped")
                ;;
        esac
    done < <("${COMP_WORDS[0]}" __complete "$current" "${prior[@]}" 2>/dev/null)
}

complete -F _zrex_complete zrex
