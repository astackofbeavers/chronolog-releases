# Is ChronoLog safe to install?

**Version 0.7.1, checked on 2026-12-30** · [Português](#é-seguro-instalar-o-chronolog)

These answers come from automatic checks on the exact file you download. The newest version is checked
again every day.
[Anyone can read what the checks do](https://github.com/astackofbeavers/chronolog-releases/blob/main/scripts/check_apk.py). The
[log of each run](https://github.com/astackofbeavers/chronolog-releases/actions/workflows/check-and-publish.yml) needs a free GitHub account.

| Question | Answer | How you can check |
| --- | --- | --- |
| Can it send my recordings over the internet? | Not by itself. It has no permission to use the internet. | On your phone: Settings, Apps, ChronoLog, Permissions. The names vary by phone. |
| Can it see my location, camera, contacts or files? | No. It doesn't ask for any of them. | On the same screen. |
| Did antivirus engines find anything? | No. 68 antivirus engines checked it on 2026-12-30 and none flagged it. Engines that ran out of time that day, counted with their answer from the week before: 2. | [See the results on VirusTotal](https://www.virustotal.com/gui/file/0aafa8b6d73d067669e00907a5cc89c277ee2332829caa6a34a41130c5088273). |
| Is this the original file? | Yes. It has ChronoLog's permanent signature. | Android refuses an update that is signed by anyone else. |
| Has it been tested? | 336 automatic tests passed. *Reported by the developer.* | You can't, because the app's code is private. |
| Do its libraries have known security flaws? | None known in the 81 libraries listed below. | Look up a library at [osv.dev](https://osv.dev/list?ecosystem=Pub). The developer provides the list. |

**Where your recordings go.** They stay on your phone. They leave it when you export and share them,
or when Android backs up your phone to your own Google account.

**What this report doesn't prove.** The app's code is private and no outside expert has reviewed it,
so nobody else can confirm which code this file was made from. These checks lower the risk. They
can't rule out every problem.

**Found a problem?** Tell the person who gave you the app.

<details><summary>The 81 libraries in the app</summary>

| Library | Version |
| --- | --- |
| archive | 4.8.0 |
| args | 2.7.0 |
| async | 2.13.1 |
| barcode | 2.2.9 |
| bidi | 2.0.13 |
| characters | 1.4.1 |
| cli_util | 0.6.2 |
| clock | 1.1.3 |
| code_assets | 2.2.0 |
| collection | 1.19.1 |
| convert | 3.1.2 |
| cross_file | 0.3.5+5 |
| crypto | 3.0.8 |
| csv | 8.1.0 |
| cupertino_ui | 1.1.8 |
| dbus | 0.8.1 |
| drift | 2.36.0 |
| ffi | 2.2.0 |
| ffi_leak_tracker | 0.1.2 |
| file | 7.0.1 |
| fixnum | 1.1.1 |
| glob | 2.2.0 |
| go_router | 18.2.1 |
| hooks | 2.2.0 |
| http | 1.7.0 |
| http_parser | 4.1.3 |
| image | 4.14.0 |
| intl | 0.20.3 |
| jni | 1.3.0 |
| jni_flutter | 1.1.1 |
| jni_util | 1.0.1 |
| listen | 1.0.1 |
| logging | 1.3.0 |
| material_color_utilities | 0.13.0 |
| material_ui | 1.14.0 |
| meta | 1.19.0 |
| mime | 2.1.0 |
| native_toolchain_c | 0.19.7 |
| objective_c | 9.6.4 |
| package_config | 3.0.0 |
| package_info_plus | 10.2.2 |
| package_info_plus_platform_interface | 4.1.0 |
| path | 1.9.1 |
| path_parsing | 1.1.0 |
| path_provider | 2.1.7 |
| path_provider_android | 2.3.2 |
| path_provider_foundation | 2.6.1 |
| path_provider_linux | 2.2.3 |
| path_provider_platform_interface | 2.1.3 |
| path_provider_windows | 2.3.1 |
| pdf | 3.14.0 |
| petitparser | 7.3.0 |
| platform | 3.2.0 |
| plugin_platform_interface | 2.1.8 |
| posix | 6.5.4 |
| process | 5.0.6 |
| pub_semver | 2.2.1 |
| qr | 3.0.3 |
| record_use | 1.1.1 |
| share_plus | 13.3.1 |
| share_plus_platform_interface | 7.2.0 |
| source_span | 1.10.2 |
| sqlite3 | 3.9.3 |
| stack_trace | 1.12.2 |
| stream_channel | 2.1.4 |
| string_scanner | 1.4.1 |
| term_glyph | 1.2.2 |
| typed_data | 1.4.0 |
| url_launcher_linux | 3.2.3 |
| url_launcher_platform_interface | 2.3.2 |
| url_launcher_web | 2.4.3 |
| url_launcher_windows | 3.1.7 |
| uuid | 4.7.0 |
| vector_math | 2.4.4 |
| wakelock_plus | 1.8.2 |
| wakelock_plus_platform_interface | 1.7.0 |
| web | 1.1.2 |
| win32 | 6.4.0 |
| xdg_directories | 1.1.0 |
| xml | 7.2.0 |
| yaml | 3.1.4 |

</details>

<details><summary>Details for technical readers</summary>

- SHA-256 of `chronolog.apk`: `0aafa8b6d73d067669e00907a5cc89c277ee2332829caa6a34a41130c5088273`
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

**Versão 0.7.1, verificada em 30/12/2026**

Estas respostas vêm de verificações automáticas feitas ao ficheiro exato que descarrega. A versão mais
recente é verificada de novo todos os dias.
[Qualquer pessoa pode ler o que as verificações fazem](https://github.com/astackofbeavers/chronolog-releases/blob/main/scripts/check_apk.py). O
[registo de cada execução](https://github.com/astackofbeavers/chronolog-releases/actions/workflows/check-and-publish.yml) requer uma conta gratuita no GitHub.

| Pergunta | Resposta | Como pode confirmar |
| --- | --- | --- |
| Pode enviar os meus registos pela Internet? | Sozinha, não. Não tem permissão para usar a Internet. | No telemóvel: Definições, Aplicações, ChronoLog, Permissões. Os nomes variam. |
| Pode ver a minha localização, câmara, contactos ou ficheiros? | Não. Não pede acesso a nada disso. | No mesmo ecrã. |
| Os antivírus encontraram alguma coisa? | Não. 68 motores antivírus analisaram-na em 30/12/2026 e nenhum a assinalou. Motores que não terminaram a tempo nesse dia, contados com a resposta da semana anterior: 2. | [Veja os resultados no VirusTotal](https://www.virustotal.com/gui/file/0aafa8b6d73d067669e00907a5cc89c277ee2332829caa6a34a41130c5088273). |
| É o ficheiro original? | Sim. Tem a assinatura permanente do ChronoLog. | O Android recusa uma atualização assinada por outra pessoa. |
| Foi testada? | 336 testes automáticos concluídos com sucesso. *Comunicado pelo programador.* | Não pode, porque o código da aplicação é privado. |
| As bibliotecas têm falhas de segurança conhecidas? | Nenhuma conhecida nas 81 bibliotecas listadas abaixo. | Procure uma biblioteca em [osv.dev](https://osv.dev/list?ecosystem=Pub). A lista é fornecida pelo programador. |

**Para onde vão os seus registos.** Ficam no telemóvel. Só saem quando os exporta e partilha, ou quando
o Android faz a cópia de segurança do telemóvel para a sua conta Google.

**O que este relatório não prova.** O código da aplicação é privado e nenhum perito externo o analisou,
por isso mais ninguém pode confirmar de que código foi feito este ficheiro. Estas verificações reduzem
o risco, mas não excluem todos os problemas.

**Encontrou um problema?** Fale com a pessoa que lhe deu a aplicação.

<details><summary>As 81 bibliotecas da aplicação</summary>

| Biblioteca | Versão |
| --- | --- |
| archive | 4.8.0 |
| args | 2.7.0 |
| async | 2.13.1 |
| barcode | 2.2.9 |
| bidi | 2.0.13 |
| characters | 1.4.1 |
| cli_util | 0.6.2 |
| clock | 1.1.3 |
| code_assets | 2.2.0 |
| collection | 1.19.1 |
| convert | 3.1.2 |
| cross_file | 0.3.5+5 |
| crypto | 3.0.8 |
| csv | 8.1.0 |
| cupertino_ui | 1.1.8 |
| dbus | 0.8.1 |
| drift | 2.36.0 |
| ffi | 2.2.0 |
| ffi_leak_tracker | 0.1.2 |
| file | 7.0.1 |
| fixnum | 1.1.1 |
| glob | 2.2.0 |
| go_router | 18.2.1 |
| hooks | 2.2.0 |
| http | 1.7.0 |
| http_parser | 4.1.3 |
| image | 4.14.0 |
| intl | 0.20.3 |
| jni | 1.3.0 |
| jni_flutter | 1.1.1 |
| jni_util | 1.0.1 |
| listen | 1.0.1 |
| logging | 1.3.0 |
| material_color_utilities | 0.13.0 |
| material_ui | 1.14.0 |
| meta | 1.19.0 |
| mime | 2.1.0 |
| native_toolchain_c | 0.19.7 |
| objective_c | 9.6.4 |
| package_config | 3.0.0 |
| package_info_plus | 10.2.2 |
| package_info_plus_platform_interface | 4.1.0 |
| path | 1.9.1 |
| path_parsing | 1.1.0 |
| path_provider | 2.1.7 |
| path_provider_android | 2.3.2 |
| path_provider_foundation | 2.6.1 |
| path_provider_linux | 2.2.3 |
| path_provider_platform_interface | 2.1.3 |
| path_provider_windows | 2.3.1 |
| pdf | 3.14.0 |
| petitparser | 7.3.0 |
| platform | 3.2.0 |
| plugin_platform_interface | 2.1.8 |
| posix | 6.5.4 |
| process | 5.0.6 |
| pub_semver | 2.2.1 |
| qr | 3.0.3 |
| record_use | 1.1.1 |
| share_plus | 13.3.1 |
| share_plus_platform_interface | 7.2.0 |
| source_span | 1.10.2 |
| sqlite3 | 3.9.3 |
| stack_trace | 1.12.2 |
| stream_channel | 2.1.4 |
| string_scanner | 1.4.1 |
| term_glyph | 1.2.2 |
| typed_data | 1.4.0 |
| url_launcher_linux | 3.2.3 |
| url_launcher_platform_interface | 2.3.2 |
| url_launcher_web | 2.4.3 |
| url_launcher_windows | 3.1.7 |
| uuid | 4.7.0 |
| vector_math | 2.4.4 |
| wakelock_plus | 1.8.2 |
| wakelock_plus_platform_interface | 1.7.0 |
| web | 1.1.2 |
| win32 | 6.4.0 |
| xdg_directories | 1.1.0 |
| xml | 7.2.0 |
| yaml | 3.1.4 |

</details>

[Relatórios de outras versões](https://github.com/astackofbeavers/chronolog-releases/tree/main/safety/versions) · [Página de download](https://github.com/astackofbeavers/chronolog-releases)
