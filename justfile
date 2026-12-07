# Download the RFC reference texts listed in RFCs/rfc-numbers.txt.
download-rfcs:
    #!/bin/sh
    set -eu

    temporary_file=
    trap 'if [ -n "$temporary_file" ]; then rm -f "$temporary_file"; fi' EXIT

    while IFS= read -r number || [ -n "$number" ]; do
        case "$number" in
            '') continue ;;
            *[!0-9]*)
                printf 'Invalid RFC number: %s\n' "$number" >&2
                exit 1
                ;;
        esac

        filename="rfc${number}.txt"
        temporary_file=$(mktemp "RFCs/.${filename}.XXXXXX")
        curl --fail --silent --show-error --location --retry 2 --max-time 60 \
            --output "$temporary_file" "https://www.rfc-editor.org/rfc/$filename"
        mv -f "$temporary_file" "RFCs/$filename"
        temporary_file=
    done < RFCs/rfc-numbers.txt
