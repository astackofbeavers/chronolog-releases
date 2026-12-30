#!/usr/bin/env python3
"""Write the safety report, in English and Portuguese, from the check results.

Usage: python3 scripts/write_report.py results.json [--latest]

Writes safety/versions/<tag>.md, and with --latest also safety/README.md.
Every sentence follows from the results, so a new permission changes the answers.
"""

import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
REPO = "https://github.com/astackofbeavers/chronolog-releases"

# Android permission -> what it opens, in each language.
SENSITIVE = {
    "LOCATION": ("your location", "a sua localização"),
    "CAMERA": ("the camera", "a câmara"),
    "RECORD_AUDIO": ("the microphone", "o microfone"),
    "CONTACTS": ("your contacts", "os seus contactos"),
    "STORAGE": ("your files", "os seus ficheiros"),
    "READ_MEDIA": ("your photos and media", "as suas fotografias e multimédia"),
    "CALENDAR": ("your calendar", "o seu calendário"),
    "SMS": ("your messages", "as suas mensagens"),
    "PHONE": ("your phone calls", "as suas chamadas"),
}


def opened_by(permissions, language):
    names = [name.rsplit(".", 1)[-1] for name in permissions if name.startswith("android.permission.")]
    return [words[language] for part, words in SENSITIVE.items() if any(part in name for name in names)]


def virustotal_link(results):
    return f"https://www.virustotal.com/gui/file/{results['apk']['sha256']}"


def tests_answer(info):
    if not info:
        return "Not reported for this version.", "Não comunicado para esta versão."
    tests = int(info["tests_passed"])
    return (
        f"{tests} automatic tests passed. *Reported by the developer.*",
        f"{tests} testes automáticos concluídos com sucesso. *Comunicado pelo programador.*",
    )


def flaws_answer(results):
    info, lookup = results["reported_by_developer"], results.get("library_flaws", {"status": "no_answer"})
    if not info:
        return "Not reported for this version.", "Não comunicado para esta versão."
    if lookup["status"] != "done":
        return "The lookup gave no answer.", "A consulta não deu resposta."
    found, accepted = len(lookup["found"]), len(info["accepted_flaws"])
    if found:
        return f"Yes, {found} known. See the list below.", f"Sim, {found} conhecidas. Veja a lista abaixo."
    if accepted:
        return (
            f"{accepted} known, looked at and accepted. The reasons are below.",
            f"{accepted} conhecidas, analisadas e aceites. As razões estão abaixo.",
        )
    return (
        f"None known in the {len(info['libraries'])} libraries listed below.",
        f"Nenhuma conhecida nas {len(info['libraries'])} bibliotecas listadas abaixo.",
    )


def licenses_answer(results):
    names = results.get("licenses", {}).get("names")
    if not names:
        return "Not checked for this version.", "Não verificado para esta versão."
    found = sorted(set(names.values()))
    return (
        f"Yes. All {len(names)} listed below have an open license that allows it ({', '.join(found)}). "
        "The license texts are inside the app's file.",
        f"Sim. As {len(names)} listadas abaixo têm uma licença aberta que o permite ({', '.join(found)}). "
        "Os textos das licenças estão dentro do ficheiro da aplicação.",
    )


def plain(text):
    """Keep text from the build harmless inside a Markdown table or list."""
    return re.sub(r"[^\w .,;:+()'/-]", "", str(text))


def libraries(results):
    info = results["reported_by_developer"]
    if not info:
        return "", ""
    found = "".join(
        f"- {plain(flaw['library'])} {plain(flaw['version'])}: "
        f"[{plain(flaw['id'])}](https://osv.dev/vulnerability/{plain(flaw['id'])})\n"
        for flaw in results.get("library_flaws", {}).get("found", [])
    )
    names = results.get("licenses", {}).get("names", {})
    rows = "\n".join(
        f"| {plain(item['name'])} | {plain(item['version'])} | {plain(names.get(item['name'], '-'))} |"
        for item in info["libraries"]
    )
    accepted = "".join(f"- {plain(item['id'])}: {plain(item['reason'])}\n" for item in info["accepted_flaws"])
    count = len(info["libraries"])
    english = f"\n<details><summary>The {count} libraries in the app</summary>\n\n| Library | Version | License |\n| --- | --- | --- |\n{rows}\n\n</details>\n"
    portuguese = f"\n<details><summary>As {count} bibliotecas da aplicação</summary>\n\n| Biblioteca | Versão | Licença |\n| --- | --- | --- |\n{rows}\n\n</details>\n"
    if accepted:
        english = f"\nKnown flaws that were accepted:\n\n{accepted}{english}"
        portuguese = f"\nFalhas conhecidas que foram aceites:\n\n{accepted}{portuguese}"
    if found:
        english = f"\nKnown flaws in libraries. They may not affect ChronoLog:\n\n{found}{english}"
        portuguese = f"\nFalhas conhecidas em bibliotecas. Podem não afetar o ChronoLog:\n\n{found}{portuguese}"
    return english, portuguese


def engines_answer(scan):
    """Say how many engines didn't finish the newest scan."""
    late = scan["engines"] - scan["answered"]
    silent = len(scan["silent"])
    english, portuguese = "", ""
    if late:
        english += f" Engines that ran out of time that day, counted with their answer from the week before: {late}."
        portuguese += f" Motores que não terminaram a tempo nesse dia, contados com a resposta da semana anterior: {late}."
    if silent:
        english += f" Engines without an answer: {silent}."
        portuguese += f" Motores sem resposta: {silent}."
    return english, portuguese


def answers(results):
    permissions = results["apk"]["permissions"]
    internet = "android.permission.INTERNET" in permissions
    link = virustotal_link(results)
    scan = results.get("virustotal", {"status": "not_run"})

    if internet:
        net = ("Yes, it has permission to use the internet.", "Sim, tem permissão para usar a Internet.")
    else:
        net = (
            "Not by itself. It has no permission to use the internet.",
            "Sozinha, não. Não tem permissão para usar a Internet.",
        )

    opened = opened_by(permissions, 0), opened_by(permissions, 1)
    if opened[0]:
        access = (f"It can ask for {', '.join(opened[0])}.", f"Pode pedir acesso a: {', '.join(opened[1])}.")
    else:
        access = ("No. It doesn't ask for any of them.", "Não. Não pede acesso a nada disso.")

    day = scan.get("scanned_on", results["checked_on"])
    day_pt = "/".join(reversed(day.split("-")))
    if scan["status"] == "done" and scan["flagged"] == 0:
        virus = (
            f"No. {scan['engines']} antivirus engines checked it on {day} and none flagged it.",
            f"Não. {scan['engines']} motores antivírus analisaram-na em {day_pt} e nenhum a assinalou.",
        )
    elif scan["status"] == "done":
        virus = (
            f"{scan['flagged']} of {scan['engines']} engines flagged it on {day}. A few flags are often false alarms, so look at the details.",
            f"{scan['flagged']} de {scan['engines']} motores assinalaram-na em {day_pt}. Poucos alertas são muitas vezes falsos, por isso veja os detalhes.",
        )
    elif scan["status"] == "no_answer":
        virus = ("No result came back in time.", "O resultado não chegou a tempo.")
    else:
        virus = ("This version hasn't been scanned yet.", "Esta versão ainda não foi analisada.")
    if "answered" in scan:
        more = engines_answer(scan)
        virus = virus[0] + more[0], virus[1] + more[1]
    if scan["status"] == "done":
        virus_check = (f"[See the results on VirusTotal]({link}).", f"[Veja os resultados no VirusTotal]({link}).")
    else:
        virus_check = (
            "Upload `chronolog.apk` at [virustotal.com](https://www.virustotal.com/gui/home/upload).",
            "Envie o `chronolog.apk` em [virustotal.com](https://www.virustotal.com/gui/home/upload).",
        )
    return net, access, virus, virus_check


def write(results):
    info = results["reported_by_developer"]
    net, access, virus, virus_check = answers(results)
    tests, flaws, licenses = tests_answer(info), flaws_answer(results), licenses_answer(results)
    parts = libraries(results)
    version, day = results["tag"].lstrip("v"), results["checked_on"]
    sha256, certificate = results["apk"]["sha256"], results["apk"]["certificates"][0]
    year, month, date = day.split("-")

    return f"""\
# Is ChronoLog safe to install?

**Version {version}, checked on {day}** · [Português](#é-seguro-instalar-o-chronolog)

These answers come from automatic checks on the exact file you download. The newest version is checked
again every day.
[Anyone can read what the checks do]({REPO}/blob/main/scripts/check_apk.py). The
[log of each run]({REPO}/actions/workflows/check-and-publish.yml) needs a free GitHub account.

| Question | Answer | How you can check |
| --- | --- | --- |
| Can it send my recordings over the internet? | {net[0]} | On your phone: Settings, Apps, ChronoLog, Permissions. The names vary by phone. |
| Can it see my location, camera, contacts or files? | {access[0]} | On the same screen. |
| Did antivirus engines find anything? | {virus[0]} | {virus_check[0]} |
| Is this the original file? | Yes. It has ChronoLog's permanent signature. | Android refuses an update that is signed by anyone else. |
| Has it been tested? | {tests[0]} | You can't, because the app's code is private. |
| Do its libraries have known security flaws? | {flaws[0]} | Look up a library at [osv.dev](https://osv.dev/list?ecosystem=Pub). The developer provides the list. |
| May the app use its libraries? | {licenses[0]} | Look up a library at [pub.dev](https://pub.dev). Its page shows the license. |

**Where your recordings go.** They stay on your phone. They leave it when you export and share them,
or when Android backs up your phone to your own Google account.

**What this report doesn't prove.** The app's code is private and no outside expert has reviewed it,
so nobody else can confirm which code this file was made from. These checks lower the risk. They
can't rule out every problem.

**Found a problem?** Tell the person who gave you the app.
{parts[0]}
<details><summary>Details for technical readers</summary>

- SHA-256 of `chronolog.apk`: `{sha256}`
- SHA-256 of the signing certificate: `{certificate}`
- GitHub signs a record of these checks. It shows that they ran on this file, not that this
  repository built it. To verify it:

```bash
gh attestation verify chronolog.apk --repo astackofbeavers/chronolog-releases \\
  --predicate-type {REPO}/apk-check/v1
```

</details>

[Reports for other versions]({REPO}/tree/main/safety/versions) · [Download page]({REPO})

---

# É seguro instalar o ChronoLog?

**Versão {version}, verificada em {date}/{month}/{year}**

Estas respostas vêm de verificações automáticas feitas ao ficheiro exato que descarrega. A versão mais
recente é verificada de novo todos os dias.
[Qualquer pessoa pode ler o que as verificações fazem]({REPO}/blob/main/scripts/check_apk.py). O
[registo de cada execução]({REPO}/actions/workflows/check-and-publish.yml) requer uma conta gratuita no GitHub.

| Pergunta | Resposta | Como pode confirmar |
| --- | --- | --- |
| Pode enviar os meus registos pela Internet? | {net[1]} | No telemóvel: Definições, Aplicações, ChronoLog, Permissões. Os nomes variam. |
| Pode ver a minha localização, câmara, contactos ou ficheiros? | {access[1]} | No mesmo ecrã. |
| Os antivírus encontraram alguma coisa? | {virus[1]} | {virus_check[1]} |
| É o ficheiro original? | Sim. Tem a assinatura permanente do ChronoLog. | O Android recusa uma atualização assinada por outra pessoa. |
| Foi testada? | {tests[1]} | Não pode, porque o código da aplicação é privado. |
| As bibliotecas têm falhas de segurança conhecidas? | {flaws[1]} | Procure uma biblioteca em [osv.dev](https://osv.dev/list?ecosystem=Pub). A lista é fornecida pelo programador. |
| A aplicação pode usar as suas bibliotecas? | {licenses[1]} | Procure uma biblioteca em [pub.dev](https://pub.dev). A página dela mostra a licença. |

**Para onde vão os seus registos.** Ficam no telemóvel. Só saem quando os exporta e partilha, ou quando
o Android faz a cópia de segurança do telemóvel para a sua conta Google.

**O que este relatório não prova.** O código da aplicação é privado e nenhum perito externo o analisou,
por isso mais ninguém pode confirmar de que código foi feito este ficheiro. Estas verificações reduzem
o risco, mas não excluem todos os problemas.

**Encontrou um problema?** Fale com a pessoa que lhe deu a aplicação.
{parts[1]}
[Relatórios de outras versões]({REPO}/tree/main/safety/versions) · [Página de download]({REPO})
"""


def main():
    results = json.loads(pathlib.Path(sys.argv[1]).read_text())
    if results["problems"]:
        raise SystemExit("The checks failed, so there is no report to write.")
    text = write(results)
    folder = ROOT / "safety/versions"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{results['tag']}.md").write_text(text, encoding="utf-8")
    if "--latest" in sys.argv[2:]:
        (ROOT / "safety/README.md").write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
