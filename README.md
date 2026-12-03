# Phishing Detector

Ferramenta defensiva em **Python** para análise estática de arquivos de e-mail no formato **EML**, auxiliando analistas de SOC na triagem de indicadores de phishing: divergências de remetente/domínio, URLs suspeitas, links disfarçados, linguagem de urgência e anexos potencialmente perigosos.

> **Segurança e Limitações:** Esta ferramenta realiza análise estática offline. **Nunca abre anexos, nunca executa arquivos e nunca acessa links encontrados no e-mail.** Além disso, **não é possível garantir a detecção de todos os ataques de phishing** (como engenharia social altamente direcionada, contas legítimas comprometidas ou ataques baseados apenas em imagens).

---

## Captura de Tela

![Phishing Detector Report](docs/screenshots/phishing-detector-report.png)

---

## Funcionalidades

- **Importação segura de arquivos `.eml`** usando a biblioteca padrão `email` do Python.
- **Análise de cabeçalhos de remetente:** detecta divergências entre `From`, `Reply-To`, `Return-Path`, spoofing de nome de exibição e falhas reportadas em `Authentication-Results` (`SPF`/`DKIM`/`DMARC`).
- **Inspeção estática de URLs:** identifica IPs literais, ofuscação com `@`, domínios Punycode (`xn--`), encurtadores de URL, TLDs de alto abuso e links `http://` de autenticação.
- **Detecção de links disfarçados:** compara o texto visível da âncora HTML (`<a>`) com o destino real (`href`).
- **Detecção de expressões de engenharia social e urgência** em português e inglês.
- **Inspeção de metadados de anexos:** sinaliza extensões perigosas (`.exe`, `.js`, `.ps1`, `.docm`, `.iso`, etc.) e extensões duplas enganosas (ex.: `.pdf.exe`) **sem extrair ou abrir o anexo**.
- **Classificação de risco explicável** (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, pontuação `0–100`) com relatório no terminal e exportação **JSON**.

---

## Instalação e Execução

```bash
git clone https://github.com/luansoyer-png/phishing-detector.git
cd phishing-detector
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Analisar e-mail suspeito fictício
python main.py sample_emails/suspicious_phishing.eml --json-out reports/phish_report.json

# Analisar e-mail legítimo fictício
python main.py sample_emails/legitimate_newsletter.eml
```

---

## Testes Automatizados

```bash
pytest -v
```

---

## Limitações Conhecidas

- Baseado em heurísticas estáticas; **não detecta 100% dos ataques de phishing**.
- Não realiza consultas externas de reputação DNS/WHOIS ou detonação em sandbox (mantendo a análise 100% offline e segura).
- Não analisa texto contido dentro de imagens ou QR Codes embutidos no corpo do e-mail.

---

## Melhorias Futuras

- Extração de hashes SHA-256 de anexos (em memória) para correlação com listas locais de IOCs.
- Análise de cabeçalhos `Received` para reconstruir a rota SMTP.
- Suporte a análise em lote de pastas de quarentena.

---

## Licença

MIT — consulte [LICENSE](LICENSE).
