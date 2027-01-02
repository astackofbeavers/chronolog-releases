# Is ChronoLog safe to install?

**Version 0.7.2, checked on 2027-01-02** · [Português](#é-seguro-instalar-o-chronolog)

These answers come from automatic checks on the exact file you download. The newest version is checked
again every day.
[Anyone can read what the checks do](https://github.com/astackofbeavers/chronolog-releases/blob/main/scripts/check_apk.py). The
[log of each run](https://github.com/astackofbeavers/chronolog-releases/actions/workflows/check-and-publish.yml) needs a free GitHub account.

| Question | Answer | How you can check |
| --- | --- | --- |
| Can it send my recordings over the internet? | Not by itself. It has no permission to use the internet. | On your phone: Settings, Apps, ChronoLog, Permissions. The names vary by phone. |
| Can it see my location, camera, contacts or files? | No. It doesn't ask for any of them. | On the same screen. |
| Did antivirus engines find anything? | No. 68 antivirus engines checked it on 2027-01-01 and none flagged it. Engines that ran out of time that day, counted with their answer from the week before: 9. Engines without an answer: 1. | [See the results on VirusTotal](https://www.virustotal.com/gui/file/a8e7ab1d45841394db632bcab4aec2b764f349b7ed214d14dab5639db380dd6b). |
| Is this the original file? | Yes. It has ChronoLog's permanent signature. | Android refuses an update that is signed by anyone else. |
| Has it been tested? | 337 automatic tests passed. *Reported by the developer.* | You can't, because the app's code is private. |
| Do its libraries have known security flaws? | None known in the 31 libraries listed below. | Look up a library at [osv.dev](https://osv.dev/list?ecosystem=Pub). The developer provides the list. |

**Where your recordings go.** They stay on your phone. They leave it when you export and share them,
or when Android backs up your phone to your own Google account.

**What this report doesn't prove.** The app's code is private and no outside expert has reviewed it,
so nobody else can confirm which code this file was made from. These checks lower the risk. They
can't rule out every problem.

**Found a problem?** Tell the person who gave you the app.

<details><summary>The 31 libraries in the app</summary>

| Library | Version |
| --- | --- |
| archive | 4.8.0 |
| async | 2.13.1 |
| barcode | 2.2.9 |
| bidi | 2.0.13 |
| characters | 1.4.1 |
| clock | 1.1.3 |
| collection | 1.19.1 |
| convert | 3.1.2 |
| crypto | 3.0.8 |
| cupertino_ui | 1.1.8 |
| drift | 2.36.0 |
| ffi | 2.2.0 |
| go_router | 18.2.1 |
| image | 4.14.0 |
| intl | 0.20.3 |
| listen | 1.0.1 |
| logging | 1.3.0 |
| material_color_utilities | 0.13.0 |
| material_ui | 1.14.0 |
| meta | 1.19.0 |
| path | 1.9.1 |
| path_parsing | 1.1.0 |
| pdf | 3.14.0 |
| petitparser | 7.3.0 |
| qr | 3.0.3 |
| sqlite3 | 3.9.3 |
| stack_trace | 1.12.2 |
| stream_channel | 2.1.4 |
| typed_data | 1.4.0 |
| vector_math | 2.4.4 |
| xml | 7.2.0 |

</details>

<details><summary>Details for technical readers</summary>

- SHA-256 of `chronolog.apk`: `a8e7ab1d45841394db632bcab4aec2b764f349b7ed214d14dab5639db380dd6b`
- SHA-256 of the signing certificate: `bd949081d3d5184f0b22933e5be2d21b6c97329de9020ca4e044ca930baf1ed3`
- GitHub signs a record of these checks. It shows that they ran on this file, not that this
  repository built it. To verify it:

```bash
gh attestation verify chronolog.apk --repo astackofbeavers/chronolog-releases \
  --predicate-type https://github.com/astackofbeavers/chronolog-releases/apk-check/v1
```

</details>

[Reports for other versions](https://github.com/astackofbeavers/chronolog-releases/tree/main/safety/versions) · [Download page](https://github.com/astackofbeavers/chronolog-releases)

---

# É seguro instalar o ChronoLog?

**Versão 0.7.2, verificada em 02/01/2027**

Estas respostas vêm de verificações automáticas feitas ao ficheiro exato que descarrega. A versão mais
recente é verificada de novo todos os dias.
[Qualquer pessoa pode ler o que as verificações fazem](https://github.com/astackofbeavers/chronolog-releases/blob/main/scripts/check_apk.py). O
[registo de cada execução](https://github.com/astackofbeavers/chronolog-releases/actions/workflows/check-and-publish.yml) requer uma conta gratuita no GitHub.

| Pergunta | Resposta | Como pode confirmar |
| --- | --- | --- |
| Pode enviar os meus registos pela Internet? | Sozinha, não. Não tem permissão para usar a Internet. | No telemóvel: Definições, Aplicações, ChronoLog, Permissões. Os nomes variam. |
| Pode ver a minha localização, câmara, contactos ou ficheiros? | Não. Não pede acesso a nada disso. | No mesmo ecrã. |
| Os antivírus encontraram alguma coisa? | Não. 68 motores antivírus analisaram-na em 01/01/2027 e nenhum a assinalou. Motores que não terminaram a tempo nesse dia, contados com a resposta da semana anterior: 9. Motores sem resposta: 1. | [Veja os resultados no VirusTotal](https://www.virustotal.com/gui/file/a8e7ab1d45841394db632bcab4aec2b764f349b7ed214d14dab5639db380dd6b). |
| É o ficheiro original? | Sim. Tem a assinatura permanente do ChronoLog. | O Android recusa uma atualização assinada por outra pessoa. |
| Foi testada? | 337 testes automáticos concluídos com sucesso. *Comunicado pelo programador.* | Não pode, porque o código da aplicação é privado. |
| As bibliotecas têm falhas de segurança conhecidas? | Nenhuma conhecida nas 31 bibliotecas listadas abaixo. | Procure uma biblioteca em [osv.dev](https://osv.dev/list?ecosystem=Pub). A lista é fornecida pelo programador. |

**Para onde vão os seus registos.** Ficam no telemóvel. Só saem quando os exporta e partilha, ou quando
o Android faz a cópia de segurança do telemóvel para a sua conta Google.

**O que este relatório não prova.** O código da aplicação é privado e nenhum perito externo o analisou,
por isso mais ninguém pode confirmar de que código foi feito este ficheiro. Estas verificações reduzem
o risco, mas não excluem todos os problemas.

**Encontrou um problema?** Fale com a pessoa que lhe deu a aplicação.

<details><summary>As 31 bibliotecas da aplicação</summary>

| Biblioteca | Versão |
| --- | --- |
| archive | 4.8.0 |
| async | 2.13.1 |
| barcode | 2.2.9 |
| bidi | 2.0.13 |
| characters | 1.4.1 |
| clock | 1.1.3 |
| collection | 1.19.1 |
| convert | 3.1.2 |
| crypto | 3.0.8 |
| cupertino_ui | 1.1.8 |
| drift | 2.36.0 |
| ffi | 2.2.0 |
| go_router | 18.2.1 |
| image | 4.14.0 |
| intl | 0.20.3 |
| listen | 1.0.1 |
| logging | 1.3.0 |
| material_color_utilities | 0.13.0 |
| material_ui | 1.14.0 |
| meta | 1.19.0 |
| path | 1.9.1 |
| path_parsing | 1.1.0 |
| pdf | 3.14.0 |
| petitparser | 7.3.0 |
| qr | 3.0.3 |
| sqlite3 | 3.9.3 |
| stack_trace | 1.12.2 |
| stream_channel | 2.1.4 |
| typed_data | 1.4.0 |
| vector_math | 2.4.4 |
| xml | 7.2.0 |

</details>

[Relatórios de outras versões](https://github.com/astackofbeavers/chronolog-releases/tree/main/safety/versions) · [Página de download](https://github.com/astackofbeavers/chronolog-releases)
