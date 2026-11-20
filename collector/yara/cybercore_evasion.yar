rule CyberCore_Binary_Padding_Overlay
{
    meta:
        description = "Detects PE binaries with large trailing null-byte or NOP padding overlays (T1027.001)"
        mitre = "T1027.001"
    strings:
        $mz = { 4D 5A }
        $pad_zero = { 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 }
        $pad_nop  = { 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 }
    condition:
        $mz at 0 and (#pad_zero > 512 or #pad_nop > 64)
}

rule CyberCore_Software_Packing_UPX_MPRESS
{
    meta:
        description = "Detects packed Windows PE executables (UPX, MPRESS, PyInstaller) in staging paths (T1027.002)"
        mitre = "T1027.002"
    strings:
        $mz = { 4D 5A }
        $upx1 = "UPX0" ascii
        $upx2 = "UPX1" ascii
        $upx3 = "UPX!" ascii
        $mpress = ".MPRESS" ascii
        $pyi = "MEI\x0c\x0b\x0a\x0b\x0e" ascii
    condition:
        $mz at 0 and any of ($upx*, $mpress, $pyi)
}

rule CyberCore_Steganography_Appended_PE_In_Image
{
    meta:
        description = "Detects embedded PE executable or script markers inside PNG/JPEG/GIF images (T1027.003)"
        mitre = "T1027.003"
    strings:
        $png = { 89 50 4E 47 0D 0A 1A 0A }
        $jpg = { FF D8 FF }
        $gif = "GIF89a" ascii
        $dos = "This program cannot be run in DOS mode" ascii
        $ps  = "powershell" nocase ascii
    condition:
        ($png at 0 or $jpg at 0 or $gif at 0) and ($dos or $ps)
}

rule CyberCore_Stripped_Or_Reflective_PE
{
    meta:
        description = "Detects reflective loader exports or stripped/anomalous PE payloads (T1027.008)"
        mitre = "T1027.008"
    strings:
        $mz = { 4D 5A }
        $refl1 = "ReflectiveLoader" ascii
        $refl2 = "_ReflectiveLoader" ascii
    condition:
        $mz at 0 and any of ($refl*)
}

rule CyberCore_Embedded_Base64_PE_In_File
{
    meta:
        description = "Detects embedded base64-encoded MZ/PE payloads inside scripts or container files (T1027.009)"
        mitre = "T1027.009"
    strings:
        $b64_mz1 = "TVqQAAMAAAAEAAAA" ascii
        $b64_mz2 = "TVpQAAIAAAAEAA8A" ascii
    condition:
        any of ($b64_mz*)
}
