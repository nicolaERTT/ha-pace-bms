# HACS e plancia

[HACS esclude i repository privati](https://www.hacs.xyz/docs/faq/private_repositories/). Il ramo prepara il formato di una [integrazione HACS](https://www.hacs.xyz/docs/publish/integration/). Il controllo locale non equivale alla convalida ufficiale.

- `hacs.json` in radice. La soglia prudenziale Home Assistant 2026.12.2 corrisponde alla versione dell’impianto originale. Versioni precedenti non verificate.
- Un solo componente in `custom_components/pace_yilink`, con manifest, icona, traduzioni, lettore e plancia inclusi. Nessun download esterno durante l’avvio.
- Il dominio è lo stesso dell’integrazione preesistente. Una seconda installazione sullo stesso sistema sovrascriverebbe quella esistente.

## Plancia su istanza di prova

Dopo il caricamento dell’integrazione, registra una sola risorsa di tipo modulo JavaScript con URL `/pace_bms_assets/panel.js?v=2.1.0`. La risorsa è servita da Home Assistant e contiene solo la scheda. Non registrare insieme la vecchia risorsa /local con lo stesso elemento. Il file [pace-view.yaml](dashboard/pace-view.yaml) descrive una singola vista.

## Prima di proporre la distribuzione

1. Risolvere i punti in [PROVENANCE.md](PROVENANCE.md) e verificare la compatibilità con la GPL-3.0-only.
2. Verificare su un’istanza isolata il caricamento del componente, la riconfigurazione, la risorsa e la compatibilità hardware.
3. Dopo autorizzazione esplicita alla pubblicazione, verificare i [requisiti generali](https://www.hacs.xyz/docs/publish/start/), eseguire Hassfest e HACS Action e provare un’installazione pulita da repository personalizzato di tipo Integration. Nessuna inclusione nel catalogo è stata richiesta.
