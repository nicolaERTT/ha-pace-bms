# PACE BMS Advanced

Versione privata di sviluppo 20.1.0b1 con plancia 2.1.0. Prove offline, nessuna installazione sull’impianto.

## Configurazione su un sistema di prova

Il profilo supportato è Yilink iPower Rack 15S da 100 Ah con firmware `P15S100A-17870-1.04T`. Occorrono Linux x86-64, privilegi root, accesso a procfs e sysfs e un FTDI FT232R 0403:6001 dedicato per ogni batteria.

1. In **Dispositivi e servizi**, aggiungi **PACE BMS Advanced** e scegli MASTER o SLAVE.
2. Inserisci il seriale USB. Per esempio, da `usb-FTDI_FT232R_USB_UART_FT123ABC-if00-port0` ricava `FT123ABC`. Non usare il nome variabile ttyUSB.
3. Inserisci **BMS S/N** e **PACK S/N** esattamente come restituiti da C2, rispettando le maiuscole. Il salvataggio non apre la seriale.
4. Autorizza il monitoraggio nelle opzioni. Il lettore verifica l’adattatore, l’esclusività, l’identità della batteria e il firmware. Ripeti per l’altro ruolo se presente.

Per sostituire l’adattatore ferma solo il lettore interessato e scegli **Riconfigura**. La ripartenza automatica viene disattivata. Il ruolo e lo storico rimangono associati alle stesse entità anche se cambi batteria. Le vecchie configurazioni prive dei tre seriali richiedono la riconfigurazione.

I seriali sono salvati nella configurazione locale di Home Assistant. La plancia mostra un codice FTDI derivato. Proteggi i backup.

[Preparazione HACS e plancia](HACS.md) · [Verifica delle licenze](PROVENANCE.md)
