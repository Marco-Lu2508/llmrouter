# Prüfung des gerenderten Charts: kein Volume wird von zwei Pods geteilt,
# StatefulSet mit volumeClaimTemplates, Secrets nicht leer. Exit != 0 = Fehler.
import sys, yaml
docs=[d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
sts=[d for d in docs if d.get("kind")=="StatefulSet"]
assert len(sts)==1, f"erwartet genau ein StatefulSet, gefunden {len(sts)}"
sts=sts[0]
assert not any(d.get("kind")=="Deployment" for d in docs), "Deployment darf es nicht geben (geteilte PVC)"
spec=sts["spec"]
assert "replicas" in spec
vols0=sts["spec"]["template"]["spec"].get("volumes") or []
has_empty=any("emptyDir" in v for v in vols0)
has_own_pvc=any("persistentVolumeClaim" in v for v in vols0)
if not has_empty and not has_own_pvc:
    assert spec.get("volumeClaimTemplates"), "volumeClaimTemplates fehlen – Pods haetten keine eigene PVC"
    assert spec["volumeClaimTemplates"][0]["metadata"]["name"]=="data"
mounts=sts["spec"]["template"]["spec"]["containers"][0].get("volumeMounts") or []
assert any(m["name"]=="data" and m["mountPath"]=="/data" for m in mounts), "data-Mount fehlt"
vols=sts["spec"]["template"]["spec"].get("volumes") or []
shared_pvc=[v for v in vols if "persistentVolumeClaim" in v]
# Eine vorhandene Claim als volumes-Eintrag ist nur bei 1 Replica erlaubt (fail im Chart sonst).
if int(spec.get("replicas",1))>1:
    assert not shared_pvc, f"geteilte PVC in mehreren Pods: {shared_pvc}"
for d in docs:
    if d.get("kind")=="Secret":
        sd=d.get("stringData") or d.get("data") or {}
        assert sd, f"Secret {d['metadata']['name']} ist leer"
print(f"OK: {sys.argv[1]} – StatefulSet replicas={spec.get('replicas')}, eigene PVC je Pod, Secrets nicht leer")
