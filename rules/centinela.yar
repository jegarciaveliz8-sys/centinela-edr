rule Centinela_Memfd_Or_Shm_Loader {
    meta:
        description = "Detecta cadenas tipicas de ejecucion fileless en Linux"
        mitre = "T1620"
    strings:
        $s1 = "/dev/shm/" ascii
        $s2 = "memfd_create" ascii
        $s3 = "LD_PRELOAD" ascii
    condition:
        2 of them
}

rule Centinela_Reverse_Shell_Strings {
    meta:
        description = "Detecta patrones comunes de reverse shell en scripts o binarios"
        mitre = "T1059.004"
    strings:
        $r1 = "/dev/tcp/" ascii
        $r2 = "mkfifo /tmp/" ascii
        $r3 = "pty.spawn" ascii
    condition:
        any of them
}
