# Website-Checker

Überwacht Websites und meldet Änderungen per Push über ntfy aufs Handy. Bedienung über die Steuerseite: https://daniel-mau.github.io/website-checker/

## Datenschutz
Das Repo ist öffentlich, die Inhalte nicht: Aufgaben (`config.enc`) und Status (`state.enc`) liegen nur verschlüsselt hier (AES-256-GCM, Schlüssel aus dem Login-Passwort per PBKDF2 mit 600.000 Runden, Parameter in `vault.json`). Protokolle und Commit-Nachrichten enthalten keine Namen oder Adressen.

## Secrets
| Name | Inhalt |
|---|---|
| `VAULT_PASSWORD` | Login-Passwort der Steuerseite, damit der Lauf entschlüsseln kann |
| `NTFY_TOPIC` | ntfy-Basisthema. Aufgaben melden an `<Basisthema>-<Aufgaben-ID>` oder an das Basisthema selbst |

## Dateien
| Datei | Zweck |
|---|---|
| `vault.json` | Salt, Runden und Prüfwert für das Passwort (keine Geheimnisse) |
| `config.enc` | Aufgaben, verschlüsselt (pflegt die Steuerseite) |
| `state.enc` | Status und Verlauf, verschlüsselt (schreibt der Checker) |
| `checker.py` | Prüfskript |
| `.github/workflows/checker.yml` | Zeitplan und Ablauf in GitHub Actions |
| `docs/index.html` | Steuerseite (GitHub Pages) |

Wer das Passwort ändern will, richtet neu ein: `vault.json` und `config.enc` löschen, Seite neu laden, Aufgaben neu anlegen, Secret `VAULT_PASSWORD` anpassen.
