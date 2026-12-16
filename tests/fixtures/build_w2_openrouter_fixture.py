"""Baut tests/fixtures/w2_openrouter_fixture.json aus den kostenlosen, öffentlichen OpenRouter-Listen-Endpunkte.

Aufruf: python3 tests/fixtures/build_w2_openrouter_fixture.py [Cache-Ordner]
Holt (GET, ohne Key) /models, /models?output_modalities=all, /providers, /videos/models, /audio/speech/models und die
Endpoint-Listen aller Fixture-Modelle, kürzt Texte/Endpoint-Listen und ergänzt synthetische Sonderfälle
(:batch, Aliase, Direkt-Anbieter-Seed, Anbieter-Seiten). Danach gen_w2_openrouter_vectors.py laufen lassen.
"""
import json
import os
import sys
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "w2_openrouter_fixture.json")
CACHE = sys.argv[1] if len(sys.argv) > 1 else "/tmp/w2_or_cache"
SITE = "https://openrouter.ai"
os.makedirs(CACHE, exist_ok=True)

MEDIA_IDS = [
    "recraft/recraft-v4", "black-forest-labs/flux.2-pro", "openai/gpt-image-2", "google/gemini-3.1-flash-image",
    "google/veo-3.1-fast", "alibaba/wan-3.0", "x-ai/grok-imagine-video", "google/gemini-omni-1.2-flash",
    "elevenlabs/eleven-v3", "hexgrad/kokoro-82m", "openai/whisper-1", "deepgram/nova-3",
    "cohere/rerank-v3.5", "amazon/rerank-v1", "openai/text-embedding-3-small", "cohere/embed-v4",
    "liquid/d1-ultra", "fish-audio/s3-pro:free",
]
MAX_EPS = 12


def get(path):
    f = os.path.join(CACHE, urllib.parse.quote(path, safe="")[:180])
    if os.path.exists(f):
        return json.load(open(f))
    req = urllib.request.Request(SITE + path, headers={"User-Agent": "lr-fixture"})
    with urllib.request.urlopen(req, timeout=40) as r:
        d = json.load(r)
    json.dump(d, open(f, "w"))
    return d


def cut(s, n=160):
    return s if not isinstance(s, str) or len(s) <= n else s[:n].rsplit(" ", 1)[0] + "..."


def trim_model(m):
    m = dict(m)
    for k in ("hugging_face_id", "is_open_weight", "knowledge_cutoff", "expiration_date", "per_request_limits",
              "default_parameters", "supported_voices"):
        m.pop(k, None)
    m["description"] = cut(m.get("description"))
    return m


def trim_ep(e):
    e = dict(e)
    e.pop("name", None)
    return e


def interesting(e):
    pr = e.get("pricing") or {}
    return bool(e.get("service_tier") or pr.get("overrides") or pr.get("discount"))


def pick(eps):
    """Alle besonderen Endpoints (Tier, Zeitpreis, Rabatt) + die ersten übrigen, höchstens MAX_EPS."""
    sp = [e for e in eps if interesting(e)]
    rest = [e for e in eps if not interesting(e)]
    out = sp[:MAX_EPS] + rest[: max(0, MAX_EPS - len(sp))]
    keep = {id(e) for e in out}
    return [trim_ep(e) for e in eps if id(e) in keep]


def main():
    old = json.load(open(OUT, encoding="utf-8")) if os.path.exists(OUT) else {}
    ids = [m["id"] for m in old.get("models", []) if ":batch" not in m["id"] and not m.get("synthetic")]
    live = {m["id"]: m for m in get("/api/v1/models")["data"]}
    live_all = {m["id"]: m for m in get("/api/v1/models?output_modalities=all")["data"]}
    models, eps_out = [], {}
    for mid in ids:
        m = trim_model(live.get(mid) or next(x for x in old["models"] if x["id"] == mid))
        if mid.startswith("~") and m.get("alias_target") is None and live.get(mid):
            m["alias_target"] = live[mid].get("alias_target")
        path = (m.get("links") or {}).get("details") or f"/api/v1/models/{mid}/endpoints"
        d = get(path)
        eps = ((d.get("data") or {}).get("endpoints")) or []
        eps_out[path] = pick(eps)
        models.append(m)
    # :batch-Variante (echte Batch-Preise je Anbieter) + synthetische Fälle
    bid = "deepseek/deepseek-v4.1-flash-1017:batch"
    bm = trim_model(live[bid] if bid in live else live_all[bid])
    models.append(bm)
    eps_out[f"/api/v1/models/{bid}/endpoints"] = [trim_ep(e) for e in (get(f"/api/v1/models/{bid}/endpoints")["data"]["endpoints"])]
    models.append({"id": "~deepseek/deepseek-flash-latest", "name": "DS Flash Latest", "canonical_slug": "~deepseek/deepseek-flash-latest",
                   "architecture": {"output_modalities": ["text"]}, "alias_target": {"slug": "deepseek/deepseek-v4.1-flash-1017"},
                   "links": {"details": "/api/v1/models/~deepseek/deepseek-flash-latest/endpoints"}, "synthetic": True})
    eps_out["/api/v1/models/~deepseek/deepseek-flash-latest/endpoints"] = []
    # Medien
    media = []
    for mid in MEDIA_IDS:
        m = trim_model(live_all[mid])
        media.append(m)
        outm = m["architecture"]["output_modalities"]
        if "image" in outm and "/api/v1/images" in (m.get("endpoints") or []):
            p = f"/api/v1/images/models/{mid}/endpoints"
            eps = get(p).get("endpoints") or []
        else:
            p = f"/api/v1/models/{mid}/endpoints"
            eps = (get(p).get("data") or {}).get("endpoints") or []
        eps_out[p] = [trim_ep(e) for e in eps][:MAX_EPS]
    vids = [v for v in get("/api/v1/videos/models")["data"] if v["id"] in MEDIA_IDS]
    speech = [dict(v, description=cut(v.get("description"))) for v in get("/api/v1/audio/speech/models")["data"] if v["id"] in MEDIA_IDS]
    for s in speech:      # Stimmen-Listen kürzen
        for o in s.get("output_modalities") or []:
            for d in (o.get("supported_parameters") or {}).values():
                if isinstance(d, dict) and isinstance(d.get("values"), list):
                    d["values"] = d["values"][:8]
    prov_all = get("/api/v1/providers")["data"]
    slugs = {e["tag"].split("/")[0] for eps in eps_out.values() for e in eps if e.get("tag")}
    slugs |= {(e.get("provider_tag") or e.get("tag") or "").split("/")[0] for eps in eps_out.values() for e in eps}
    providers = [{"slug": p["slug"], "name": p.get("name")} for p in prov_all if p["slug"] in slugs]
    pages = {"baidu": "Baidu Qianfan Models | OpenRouter", "together": "Together AI Models | OpenRouter",
             "alibaba": "Alibaba Cloud Int. | OpenRouter", "deepinfra": "OpenRouter", "morph": "Morph &amp; Co Models | OpenRouter"}
    fx = {
        "min_models": 1, "site": "http://127.0.0.1:1/or", "base": "http://127.0.0.1:1/or/api/v1",
        "parent": old.get("parent") or {"name": "openrouter", "label": "OpenRouter", "fee_pct": 5.5, "or_scope": "all", "or_exclude": None, "or_opts": None},
        # Vorbelegung: direkt angebundener DeepSeek-/OpenAI-Zugang (→ weich ausgeschlossen), altes Modell mit Alias
        "seed": {
            "providers": [{"name": "ds-direct", "base_url": "https://api.deepseek.com/v1", "type": "openai"},
                          {"name": "oa-direct", "base_url": "https://api.openai.com/v1", "type": "openai"}],
            "models": [{"slug": "deepseek/deepseek-v4.1-flash-1017", "name": "DS Flash", "author": "deepseek", "aliases": None, "output_modalities": "text"},
                       {"slug": "deepseek/old-flash", "name": "Old Flash", "author": "deepseek",
                        "aliases": "~deepseek/deepseek-flash-latest, keep-me", "output_modalities": "text"},
                       {"slug": "openai/text-embedding-3-small", "name": "Emb Small", "author": "openai", "aliases": None, "output_modalities": "embeddings"},
                       {"slug": "deepgram/nova-3", "name": "Nova 3 Chat", "author": "deepgram", "aliases": None, "output_modalities": "text"}],
            "routes": [{"model": "deepseek/deepseek-v4.1-flash-1017", "provider": "ds-direct", "upstream_model": "deepseek-flash", "price_in": 0.15, "price_out": 0.6},
                       {"model": "openai/text-embedding-3-small", "provider": "oa-direct", "upstream_model": "text-embedding-3-small", "price_in": 0.02, "price_out": 0},
                       {"model": "deepgram/nova-3", "provider": "ds-direct", "upstream_model": "nova", "price_in": 1, "price_out": 1}],
        },
        "models": models, "media_models": media, "providers": providers, "endpoints": eps_out,
        "videos": vids, "speech": speech, "pages": pages,
    }
    json.dump(fx, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1, sort_keys=False)
    print("geschrieben", OUT, os.path.getsize(OUT), "Bytes;", len(models), "Modelle,", len(media), "Medien,", len(eps_out), "Endpoint-Listen")


if __name__ == "__main__":
    main()
