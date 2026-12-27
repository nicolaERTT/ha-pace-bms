# Verifica delle licenze e delle fonti

Questa revisione riguarda i file del ramo di sviluppo. La [GPL-3.0-only](LICENSE) riguarda i contributi originali nei limiti dei diritti disponibili. I materiali di terzi restano soggetti alle rispettive condizioni. Mantieni privato il progetto durante la revisione.

| Origine | Riscontro | Azione prima della distribuzione |
| --- | --- | --- |
| [Gobel Battery HA Integration](https://github.com/fancyui/Gobel-Battery-HA-Integration) | Il progetto GitHub indica GPL-3.0. Il rapporto R16 registra la consultazione del trasporto e del coordinatore, senza fork né importazione. | Non risultano moduli Gobel inclusi. Verificare eventuali adattamenti prima della distribuzione. |
| [pySerial](https://github.com/pyserial/pyserial/blob/master/LICENSE.txt) | Licenza BSD, consultato per confronto. Il lettore usa le API POSIX della libreria standard Python. | Nessun pacchetto pySerial incluso o richiesto. |
| PbmsTools V2.5 / SOKTools | L’archivio decompilato indicato dalle note R16 è stato identificato tramite SHA-256. AssemblyInfo indica PbmsTools V2.5. Nessun file di licenza o EULA individuato nell’archivio. | Verificare autorizzazione o documentare un’implementazione indipendente prima della pubblicazione. |
| Logo | Nuova grafica generata a partire dalla referenza fornita. | Verificare diritti sulla referenza e uso del marchio. Nessuna affiliazione ufficiale dichiarata. |

## Punti da esaminare

- `worker/alarm_semantics.py` riporta corrispondenze con rami di FrmMain.cs e chiavi di lingua.
- `worker/identity.py` e `custom_components/pace_yilink/parameters.py` citano FrmMain.cs. Riesaminare anche i comandi e le relative codifiche.
- Non sono stati aggiunti archivi decompilati, file C#, acquisizioni personali o diagnostiche reali al repository.

La provenienza di ogni singola riga non è certificata. La consultazione di un progetto GPL non basta da sola a stabilire la licenza di questo codice. [Guida GitHub alle licenze](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/licensing-a-repository).
