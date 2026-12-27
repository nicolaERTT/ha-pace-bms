# PACE BMS Advanced

Copia privata per sviluppo derivata dalla R20.0.12 e dalla plancia 2.0.10. Il dominio interno rimane `pace_yilink`. I seriali sono fittizi. Questa copia non è un aggiornamento da installare.

## Struttura

- `custom_components/pace_yilink` contiene integrazione, traduzioni, logo e lettore isolato.
- `worker` contiene i sorgenti del lettore RS232.
- `dashboard` contiene la scheda Lovelace.
- `tests` contiene prove offline per entrambe le batterie con dati sintetici.

La versione di partenza è stata utilizzata con due Yilink iPower Rack 15S da 100 Ah. La compatibilità con altre batterie e la nuova copia richiedono prove hardware. Prima della distribuzione restano da completare la configurazione delle identità, la verifica delle licenze e il collaudo. Vedi [README](README.md) per i comandi locali.
