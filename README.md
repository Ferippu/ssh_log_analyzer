# Analisador Interativo de Logs SSH e CLI 🛡️

Uma ferramenta avançada de linha de comando (CLI) desenvolvida para operações de **SOC (Security Operations Center)**. Este projeto analisa logs do serviço SSH (`/var/log/auth.log` do Linux), identifica padrões de ataque e fornece um terminal interativo (REPL) para análise e detecção de *Credential Stuffing* e Força Bruta.

##  Contexto e Solução
A triagem de incidentes em servidores SSH expostos geralmente envolve a leitura manual de milhares de linhas de log, ou meios não tão seguros, o que torna o processo de análise ineficiente e propenso a falhas. Esta ferramenta resolve o problema, facilitando o processo de análise e identificação de falhas:
- **Dashboard:** Agrega e classifica atividades suspeitas em segundos.
- **Análise de possíveis Ataques:** Calcula a cadência, duração e intervalo de tentativas de invasão para distinguir automações (botnets) de falhas humanas.
- **Investigação:** Permite que o analista faça consultas em tempo real na memória (hot-analysis) sem precisar reprocessar o log.
- **Customizável:** Esse log analyzer foi construído especificamente para verificação de atividades supeitas, mas está totalmente comentado e pode ser facilmente modulado para executar outras funções

##  Funcionalidades e Como Utilizar (SOC Shell)
ANTES DE INICIAR, altere o caminho do arquivo que será objeto de análise. Assim, ao iniciar, uma análise inicial do log é gerada com os IP maior quantidade de atividades suspeitas. Após, será exibido um terminal interativo com os seguintes comandos:
- `!iplist <ID>`: Detalhes das atividades de um determinado IP pelo ID do dashboard inicial.
- `!useriplist <usr>`: IP's X usuário específico, detalhando quais IPs possívelmente atacaram um usuário específico e com qual cadência.
- `!credstuff`: Analisa o comportamento contra os 5 usuários mais visados para detectar padrões de *Credential Stuffing* (ataques "low and slow" ou distribuídos).
- `!bforce`: Identifica IPs suspeitos de Força Bruta.
- `!setlogpath <"caminho">`: Permite o *hot-swap* de logs. Altera o arquivo em análise e limpa a memória em tempo real sem derrubar o shell.

##  Tecnologias e Arquitetura
- **Python 3.10+**: Core do projeto utilizando bibliotecas nativas (Zero dependências externas).
- **Type Hinting & Pylance Strict**: Código 100% tipado e seguro, garantindo arquitetura limpa e livre de *warnings*.
- **Dataclasses & Regex**: Modelagem de dados orientada a objetos (POO) com extração de eventos via Expressões Regulares de alta performance.

### Instalação
Clone o repositório para o seu ambiente local (compatível nativamente com Windows e Linux):
```bash
git clone [https://github.com/ferippu/ssh-log-analyzer.git](https://github.com/ferippu/ssh-log-analyzer.git)
cd ssh-log-analyzer
