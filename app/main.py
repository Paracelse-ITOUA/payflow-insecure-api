import hashlib
import re
import yaml
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from app.config import APP_NAME, APP_VERSION
from app.database import get_connection, init_db

app = FastAPI(title=APP_NAME, version=APP_VERSION)
init_db()


class WebhookConfigPayload(BaseModel):
    config_yaml: str


# Liste blanche : un nom d'hôte DNS ne contient que lettres, chiffres, '.' et '-'.
# Tout caractère interprétable par un shell (; | & $ ` espace...) est donc refusé.
HOSTNAME_PATTERN = re.compile(r"^[A-Za-z0-9.-]{1,253}$")


@app.get("/health")
def health_check():
    return {"status": "ok", "service": APP_NAME, "version": APP_VERSION}


@app.get("/transactions/{merchant_id}")
def list_merchant_transactions(merchant_id: str):
    conn = get_connection()
    cursor = conn.cursor()
    # [C2] Correction Injection SQL : requête paramétrée.
    # Le '?' est un emplacement réservé : SQLite reçoit la requête et la valeur séparément,
    # la valeur est toujours traitée comme une donnée, jamais comme du code SQL.
    cursor.execute(
        "SELECT id, merchant_id, amount, currency, status FROM transactions WHERE merchant_id = ?",
        (merchant_id,),
    )
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return {"merchant_id": merchant_id, "count": len(rows), "transactions": rows}


@app.get("/diagnostics/check-host")
def check_partner_host(host: str):
    # [C2] Correction Injection de commande :
    # 1) Sanitizer : validation par liste blanche, rejet HTTP 400 sinon.
    if not HOSTNAME_PATTERN.fullmatch(host):
        raise HTTPException(status_code=400, detail="Invalid host name")
    # 2) Suppression du sink : 'echo' ne faisait que produire une chaîne, Python le fait seul.
    #    Plus aucun processus externe -> plus d'injection possible, et compatible avec l'image
    #    distroless (C4), qui ne contient ni /bin/sh ni /bin/echo.
    output = f"Host check queued for {host}"
    return {"host": host, "status": "checked", "detail": output.strip()}


@app.post("/webhooks/parse-config")
def parse_webhook_config(payload: WebhookConfigPayload):
    # [C2] Correction Désérialisation YAML : safe_load (SafeLoader) ne construit que des
    # types simples (dict, list, str, int...). Les tags !!python/object/apply:... qui
    # permettent d'exécuter du code à la désérialisation sont refusés.
    try:
        parsed = yaml.safe_load(payload.config_yaml)
    except yaml.YAMLError:
        # Tag dangereux ou YAML mal formé : rejet propre (400) au lieu d'une erreur 500
        raise HTTPException(status_code=400, detail="Invalid YAML")
    if not isinstance(parsed, dict):
        raise HTTPException(status_code=400, detail="Invalid YAML mapping")
    return {"status": "parsed", "config": parsed}


@app.get("/invoices/{invoice_id}/etag")
def get_invoice_cache_etag(invoice_id: str):
    """
    Computes a public HTTP cache ETag for an invoice header.
    Note: Used strictly for HTTP caching/deduplication, NOT for passwords or cryptographic integrity.
    """
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT invoice_id, amount, currency FROM invoices WHERE invoice_id = ?",
        (invoice_id,),
    )
    row = cursor.fetchone()
    conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Invoice not found")

    raw_cache_key = f"{row['invoice_id']}:{row['amount']}:{row['currency']}"
    # [C2] FAUX POSITIF requalifié (voir DECISIONS.md §2) : MD5 sert ici d'empreinte de cache
    # HTTP (ETag) sur des données non secrètes, pas de mot de passe ni de signature.
    # Le contrat CDN (test_invoice_cache_etag_format) impose un hash MD5 hex de 32 caractères.
    etag = hashlib.md5(raw_cache_key.encode("utf-8")).hexdigest()  # nosemgrep: python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5
    return {"invoice_id": invoice_id, "etag": etag}
