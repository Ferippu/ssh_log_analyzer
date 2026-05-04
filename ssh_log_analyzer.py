import re
import os
import argparse
from datetime import datetime, timedelta
from collections import defaultdict, Counter
from dataclasses import dataclass, field
from typing import Dict, List, Set, Optional


# Assinaturas de comportamento suspeito via Regex adaptável para cada necessidade
SUSPICIOUS_PATTERNS = [
    re.compile(r"(?P<date>\w{3}\s+\d+\s\d{2}:\d{2}:\d{2}).*?(?P<reason>Failed (?:password|publickey)) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"),
    re.compile(r"(?P<date>\w{3}\s+\d+\s\d{2}:\d{2}:\d{2}).*?(?P<reason>Invalid user) (?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"),
    re.compile(r"(?P<date>\w{3}\s+\d+\s\d{2}:\d{2}:\d{2}).*?(?P<reason>maximum authentication attempts exceeded) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"),
    re.compile(r"(?P<date>\w{3}\s+\d+\s\d{2}:\d{2}:\d{2}).*?(?P<reason>Bad protocol version).*?from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"),
]


@dataclass
class SSHEvent:
    """Representa um único evento suspeito isolado."""
    raw_date: str
    timestamp: datetime
    reason: str
    user: str
    ip: str


def _empty_events_list() -> List[SSHEvent]:
    return []


@dataclass
class TargetActivityData:
    """Guarda a trilha de eventos contra um usuário específico."""
    events: List[SSHEvent] = field(default_factory=_empty_events_list)

    @property
    def count(self) -> int:
        return len(self.events)


@dataclass
class SuspiciousActivityData:
    """Guarda a trilha completa de eventos de um IP para análise."""
    events: List[SSHEvent] = field(default_factory=_empty_events_list)

    @property
    def count(self) -> int:
        return len(self.events)


class LinuxSSHLogAnalyzer:
    def __init__(self, log_path: str, threshold: int):
        self.log_path: str = log_path
        self.threshold: int = threshold
        # Dados agregados por IP
        self.suspicious_activity: Dict[str, SuspiciousActivityData] = defaultdict(SuspiciousActivityData)
        # Dados agregados por Usuário
        self.target_activity: Dict[str, TargetActivityData] = defaultdict(TargetActivityData)
        
        self.sorted_offenders: List[str] = []

    def _parse_date(self, date_str: str) -> datetime:
        """Converte a data do log para objeto datetime para calcular intervalos."""
        try:
            return datetime.strptime(date_str, "%b %d %H:%M:%S")
        except ValueError:
            return datetime.min

    def process_logs(self) -> None:
        """Faz o parsing do log."""
        if not os.path.exists(self.log_path):
            print(f"[!] Erro: Arquivo de log não encontrado em '{self.log_path}'")
            return

        try:
            with open(self.log_path, "r", encoding="utf-8", errors="replace") as file:
                for line in file:
                    for pattern in SUSPICIOUS_PATTERNS:
                        match = pattern.search(line)
                        if match:
                            match_dict = match.groupdict()
                            
                            ip: Optional[str] = match_dict.get("ip")
                            date_str: str = str(match_dict.get("date", ""))
                            reason: str = str(match_dict.get("reason", "Unknown Activity"))
                            user: str = str(match_dict.get("user") or "N/A")

                            if ip:
                                dt: datetime = self._parse_date(date_str)
                                event = SSHEvent(raw_date=date_str, timestamp=dt, reason=reason, user=user, ip=ip)
                                
                                # Popula visão por IP
                                self.suspicious_activity[ip].events.append(event)
                                # Popula visão por Usuário
                                if user != "N/A":
                                    self.target_activity[user].events.append(event)
                            break
        except Exception as e:
            print(f"[!] Erro ao ler o arquivo: {e}")

    def report_dashboard(self) -> None:
        """Exibe a tabela de visão geral e popula a lista ordenada por tenta por IPs."""
        print("\n" + "="*115)
        print(f"{'RELATÓRIO DE ATIVIDADE SUSPEITA - DASHBOARD':^115}")
        print("="*115)
        print(f"{'ID':<4} | {'Endereço IP':<16} | {'Tentativas':<10} | {'Último Registro':<18} | {'Usuários'}")
        print("-" * 115)

        filtered_items = [(ip, data) for ip, data in self.suspicious_activity.items() if data.count >= self.threshold]
        sorted_items = sorted(filtered_items, key=lambda item: item[1].count, reverse=True)

        for index, (ip, data) in enumerate(sorted_items, start=1):
            self.sorted_offenders.append(ip)
            
            data.events.sort(key=lambda e: e.timestamp)
            last_date: str = data.events[-1].raw_date
            
            users_counter: Counter[str] = Counter(e.user for e in data.events)
            top_users: List[str] = [u for u, _ in users_counter.most_common(3)]
            
            users_str: str = ", ".join(top_users)
            if len(users_counter) > 3:
                 users_str += "..."
                
            print(f"[{index:<2}] | {ip:<16} | {data.count:<10} | {last_date:<18} | {users_str}")

        if not self.sorted_offenders:
            print(f"\n[+] Nenhum IP excedeu o limite de {self.threshold} eventos suspeitos.")

    def _format_timedelta(self, td: timedelta) -> str:
        """Formata o objeto timedelta para leitura."""
        total_seconds: int = int(td.total_seconds())
        if total_seconds < 0:
            return "0s (Tempo reverso ou erro de parsing)"
            
        hours, remainder = divmod(total_seconds, 3600)
        minutes, seconds = divmod(remainder, 60)
        
        parts: List[str] = []
        if hours > 0: parts.append(f"{hours}h")
        if minutes > 0: parts.append(f"{minutes}m")
        parts.append(f"{seconds}s")
        
        return " ".join(parts)

    def _calculate_metrics(self, events: List[SSHEvent]) -> tuple[datetime, datetime, timedelta, timedelta]:
        """calcula tempos e intervalos a partir de uma lista de eventos."""
        first_time: datetime = events[0].timestamp
        last_time: datetime = events[-1].timestamp
        total_interval: timedelta = last_time - first_time
        
        avg_interval: timedelta = timedelta(0)
        if len(events) > 1:
            avg_interval = total_interval / (len(events) - 1)
            
        return first_time, last_time, total_interval, avg_interval

    def execute_iplist_command(self, index: int) -> None:
        """Gera um relatório detalhado para um IP específico."""
        if index < 1 or index > len(self.sorted_offenders):
            print("[!] ID inválido. Verifique o número na tabela acima.")
            return

        ip: str = self.sorted_offenders[index - 1]
        data: SuspiciousActivityData = self.suspicious_activity[ip]
        events: List[SSHEvent] = sorted(data.events, key=lambda e: e.timestamp)

        _, _, total_interval, avg_interval = self._calculate_metrics(events)

        reason_to_users: Dict[str, Set[str]] = defaultdict(set)
        user_counter: Counter[str] = Counter()

        for event in events:
            reason_to_users[event.reason].add(event.user)
            user_counter[event.user] += 1

        print("\n" + "="*80)
        print(f"🔍 LUPA: IP {ip}".center(80))
        print("="*80)
        
        print("\n[+] REGISTRO COMPLETO DA LOG:")
        print(f"    - Primeiro Registro : {events[0].raw_date}")
        print(f"    - Último Registro   : {events[-1].raw_date}")
        print(f"    - Duração Total     : {self._format_timedelta(total_interval)}")
        print(f"    - Intervalo Médio   : {self._format_timedelta(avg_interval)} por tentativa")
        if avg_interval.total_seconds() < 2:
            print("      ⚠️  Atenção: Intervalo extremamente baixo. Possível automação.")

        print("\n[+] REGISTRO DE ERRO POR USUÁRIO:")
        for reason, users in reason_to_users.items():
            users_list: str = ", ".join(users)
            if len(users_list) > 60:
                users_list = users_list[:57] + "..."
            print(f"    - {reason} [{users_list}]")

        print("\n[+] TENTATIVAS POR USUÁRIOS:")
        users_stats: List[str] = [f"{str(u)}[{int(c)}]" for u, c in user_counter.most_common()]
        
        formatted_stats: str = ""
        for i in range(0, len(users_stats), 5):
            formatted_stats += "    - " + ", ".join(users_stats[i:i+5]) + "\n"
        
        print(formatted_stats.rstrip())
        print("="*80)

    def execute_useriplist_command(self, target_user: str) -> None:
        """Gera um relatório detalhado focado em quem atacou um usuário específico."""
        if target_user not in self.target_activity:
            print(f"[!] Usuário '{target_user}' não possui registros de falhas nos logs lidos.")
            return

        data: TargetActivityData = self.target_activity[target_user]
        events: List[SSHEvent] = sorted(data.events, key=lambda e: e.timestamp)

        _, _, total_interval, avg_interval = self._calculate_metrics(events)

        reason_to_ips: Dict[str, Set[str]] = defaultdict(set)
        ip_counter: Counter[str] = Counter()

        for event in events:
            reason_to_ips[event.reason].add(event.ip)
            ip_counter[event.ip] += 1

        print("\n" + "="*80)
        print(f"🔍 LUPA: Usuário '{target_user}'".center(80))
        print("="*80)
        
        print(f"\n[+] REGISTRO COMPLETO DA LOG: '{target_user}':")
        print(f"    - Total de Tentativas : {len(events)}")
        print(f"    - Primeiro Registro   : {events[0].raw_date}")
        print(f"    - Último Registro     : {events[-1].raw_date}")
        print(f"    - Duração Total       : {self._format_timedelta(total_interval)}")
        print(f"    - Intervalo Médio     : {self._format_timedelta(avg_interval)} por tentativa global")

        print("\n[+] REGISTRO DE ERRO POR IP:")
        for reason, ips in reason_to_ips.items():
            ips_list: str = ", ".join(ips)
            if len(ips_list) > 60:
                ips_list = ips_list[:57] + "..."
            print(f"    - {reason} [{ips_list}]")

        print("\n[+] IPs suspeitos por Volume de Tentativas:")
        ip_stats: List[str] = [f"{str(ip)}[{int(c)}]" for ip, c in ip_counter.most_common()]
        
        formatted_stats: str = ""
        for i in range(0, len(ip_stats), 4):
            formatted_stats += "    - " + ", ".join(ip_stats[i:i+4]) + "\n"
        
        print(formatted_stats.rstrip())
        print("="*80)

    def execute_credstuff_command(self) -> None:
        """Analisa os top 5 usuários mais registrados para detectar Credential Stuffing."""
        print("\n" + "="*100)
        print(f"🕵️  ANÁLISE DE CREDENTIAL STUFFING".center(100))
        print("="*100)

        valid_targets = {u: d for u, d in self.target_activity.items() if u != "N/A"}
        top_targets = sorted(valid_targets.items(), key=lambda item: item[1].count, reverse=True)[:5]

        if not top_targets:
            print("[+] Dados insuficientes para análise.")
            return

        for user, data in top_targets:
            events = sorted(data.events, key=lambda e: e.timestamp)
            unique_ips = len(set(e.ip for e in events))
            _, _, total_interval, avg_interval = self._calculate_metrics(events)
            
            is_stuffing = "Provavelmente não"
            
            if unique_ips > 3 or (avg_interval.total_seconds() > 600 and data.count > 5):
                 is_stuffing = "🚨 Provavelmente sim"

            print(f"[+] Alvo: {user}")
            print(f"    - Total Falhas      : {data.count} tentativas originadas de {unique_ips} IP(s) diferente(s)")
            print(f"    - Intervalo Geral   : {self._format_timedelta(total_interval)} (Entre o primeiro e o último ataque)")
            print(f"    - Intervalo Médio   : {self._format_timedelta(avg_interval)}")
            print(f"    - Possível Stuffing : {is_stuffing}")
            print("-" * 100)

    def execute_bforce_command(self) -> None:
        """Detecta ataque de Força Bruta baseada em alta volumetria em baixo tempo."""
        print("\n" + "="*100)
        print(f"🔨 REGISTRO DE ATAQUES DE FORÇA BRUTA".center(100))
        print("="*100)
        
        brute_forcers_found: bool = False

        for ip, data in self.suspicious_activity.items():
            if data.count < 10:
                continue
                
            events = sorted(data.events, key=lambda e: e.timestamp)
            _, _, total_interval, avg_interval = self._calculate_metrics(events)
            
            if avg_interval.total_seconds() < 5:
                brute_forcers_found = True
                target_users: Set[str] = set(e.user for e in events)
                
                print(f"[🚨 ALERTA] IP: {ip}")
                print(f"    - Tentativas Feitas : {data.count} ataques em {self._format_timedelta(total_interval)}")
                print(f"    - Cadência (Média)  : 1 tentativa a cada {self._format_timedelta(avg_interval)}")
                print(f"    - Foco Principal    : {', '.join(list(target_users)[:3])}")
                print(f"    - Status            : ALTO RISCO. Recomendado Bloqueio.")
                print("-" * 100)

        if not brute_forcers_found:
            print("[+] Nenhum IP apresentou padrão agressivo de força bruta em um curto período.")
        print("="*100)

    def execute_setlogpath_command(self, new_path: str) -> None:
        """Altera o caminho da log em tempo real, limpa a memória e reprocessa o dashboard."""
        # Limpa possíveis aspas que o usuário pode colocar ao copiar o caminho
        clean_path = new_path.strip("\"'")
        
        if not os.path.exists(clean_path):
            print(f"[!] Erro: O arquivo ou diretório '{clean_path}' não foi encontrado.")
            return
            
        print(f"\n[*] Alterando o caminho do log alvo para: {clean_path}")
        self.log_path = clean_path
        
        # O passo mais importante do hot-swap: Limpar a memória do contexto anterior
        self.suspicious_activity.clear()
        self.target_activity.clear()
        self.sorted_offenders.clear()
        
        # Inicia a reavaliação completa
        self.process_logs()
        self.report_dashboard()

    def start_interactive_shell(self) -> None:
        """Loop REPL do SOC."""
        print("\n" + "-"*115)
        print(" | LOG ANALYZER | Comandos Disponíveis:")
        print("   !iplist <ID>            -> Detalhes do IP pelo ID da tabela.")
        print("   !useriplist <usr>       -> IP's X usuário específico.")
        print("   !credstuff              -> Detalha os 5 usuários mais atacados para detecção de Credential Stuffing.")
        print("   !bforce                 -> Localiza possíveis IPs operando força bruta.")
        print("   !setlogpath <\"caminho\"> -> Altera o arquivo de log atual, limpa a memória e reprocessa a análise.")
        print("   exit                    -> Encerra a ferramenta.")
        print("-" * 115)

        while True:
            try:
                # Pegamos a entrada crua para não destruir o Case do Path do Windows
                raw_cmd: str = input("\nLogAnalyzer> ").strip()
                
                if not raw_cmd:
                    continue
                
                # Para facilitar a lógica dos comandos, apenas o primeiro token vai para lowercase
                parts: List[str] = raw_cmd.split(maxsplit=1)
                base_cmd: str = parts[0].lower()
                
                if base_cmd in ['exit', 'quit']:
                    print("[+] Encerrando Ferramenta...")
                    break
                
                elif base_cmd == "!iplist" and len(parts) == 2 and parts[1].isdigit():
                    self.execute_iplist_command(int(parts[1]))
                    
                elif base_cmd == "!useriplist" and len(parts) == 2:
                    target_user: str = parts[1].strip()
                    self.execute_useriplist_command(target_user)
                    
                elif base_cmd == "!credstuff":
                    self.execute_credstuff_command()
                    
                elif base_cmd == "!bforce":
                    self.execute_bforce_command()
                    
                elif base_cmd == "!setlogpath" and len(parts) == 2:
                    new_path: str = parts[1].strip()
                    self.execute_setlogpath_command(new_path)
                    
                else:
                    print("[!] Comando inválido. Verifique a lista de comandos suportados ou digite 'exit'.")

            except KeyboardInterrupt:
                print("\n[+] Operação cancelada pelo usuário. Encerrando...")
                break


def main() -> None:
    parser = argparse.ArgumentParser(description="Ferramenta para análise de logs SSH.")
    default_log = r"CAMINHO/LOGS"
    
    parser.add_argument("--file", default=default_log, help="Caminho para o arquivo auth.log")
    parser.add_argument("--threshold", type=int, default=5, help="Mínimo de anomalias para listar no Dashboard.")
    
    args = parser.parse_args()

    analyzer = LinuxSSHLogAnalyzer(str(args.file), int(args.threshold))
    analyzer.process_logs()
    
    # Se ele achar o log na inicialização, gera a tabela, se não, pula para o shell limpo.
    if analyzer.sorted_offenders or os.path.exists(analyzer.log_path):
         analyzer.report_dashboard()
         
    analyzer.start_interactive_shell()


if __name__ == "__main__":
    main()
