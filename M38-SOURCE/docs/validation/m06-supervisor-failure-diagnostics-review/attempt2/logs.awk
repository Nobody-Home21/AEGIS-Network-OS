
        function opaque(text,    i,run) {
            run=0
            for (i=1; i<=length(text); i++) {
                if (substr(text,i,1) ~ /^[A-Za-z0-9+\/=]$/) run++; else run=0
                if (run>=48) return 1
            }
            return 0
        }
        /-----BEGIN / { pem=1; suppressed++; next }
        /-----END / { pem=0; suppressed++; next }
        pem { suppressed++; next }
        {
            line=$0; gsub(/\t/," ",line); lower=tolower(line)
            if (length(line)>512 || line ~ /[[:cntrl:]]/ || lower ~ /(password|passphrase|authorization|bearer|token|secret|private.?key)/ || opaque(line)) { suppressed++; next }
            if (line ~ /^(Error:|Caused by:|WARNING:|ERROR:|FATAL:|thread |note:|Owned |AEGIS |[A-Z][a-z][a-z] [A-Z][a-z][a-z] |[0-9][0-9][0-9][0-9][-\/]|[0-9]+:[CMSX] |[ ]*\[[ ]*[0-9]+\.[0-9]+\])/) print line
            else suppressed++
        }
        END { printf "DIAG_LOG_SUPPRESSED lines=%d\n",suppressed }