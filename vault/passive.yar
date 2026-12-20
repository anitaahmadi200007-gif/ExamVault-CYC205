/* Conservative rules for passive exam documents. The last rule uses a harmless
   marker so that presenters can demonstrate a rejection without any malware. */
rule Active_PDF_Content {
    strings:
        $js = /\/(JS|JavaScript|Launch|RichMedia|EmbeddedFile|XFA|SubmitForm|GoToR|ImportData|AA)\b/
    condition:
        $js
}
rule Embedded_Executable {
    strings:
        $pe = "This program cannot be run in DOS mode"
        $elf = { 7F 45 4C 46 02 01 01 }
    condition:
        any of them
}
rule Training_Marker {
    strings:
        $demo = "EV_LOCAL_TRAINING_REJECT"
    condition:
        $demo
}
