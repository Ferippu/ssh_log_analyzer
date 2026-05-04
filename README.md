# Analisador Automático de Logs SSH e Mitigação de Força Bruta 🛡️

Este projeto é uma ferramenta de automação para operações de **SOC (Security Operations Center)** e **Blue Team**. O script foi desenvolvido para processar arquivos de log do Linux (`auth.log`), identificar padrões de ataques de força bruta contra o serviço SSH e fornecer uma base para resposta a incidentes.

## Contexto e Objetivo
Servidores expostos à internet recebem milhares de tentativas de login automatizadas diariamente. A análise manual desses logs é inviável. Esta ferramenta resolve o problema de:
- **Triagem Automática:** Identifica IPs recorrentes que falham na autenticação.
- **Visibilidade:** Gera relatórios claros sobre quais usuários estão sendo visados.
- **Resposta a Incidentes:** Estrutura a base para bloqueio automático via Firewall (UFW).

## Tecnologias Utilizadas
- **Python 3.10+**: Core do projeto.
- **Expressões Regulares (Regex)**: Para parsing preciso e performático de logs textuais.
- **Subprocess**: Interface para comandos de sistema operacional.
- **Linux/Unix**: Ambiente alvo dos logs.

## Como Utilizar

### Pré-requisitos
Certifique-se de ter o Python instalado. Não são necessárias bibliotecas externas (usamos apenas a biblioteca padrão).

```bash
python --version
