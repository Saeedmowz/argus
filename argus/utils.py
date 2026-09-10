"""Shared utilities for colored terminal output."""

from colorama import Fore, Style, init

init(autoreset=True)

SEVERITY_COLOR = {
    "info": Fore.CYAN,
    "low": Fore.BLUE,
    "medium": Fore.YELLOW,
    "high": Fore.MAGENTA,
    "critical": Fore.RED,
}


def banner(text: str) -> None:
    width = max(60, len(text) + 4)
    print(Fore.CYAN + Style.BRIGHT + "=" * width)
    print(Fore.CYAN + Style.BRIGHT + text.center(width))
    print(Fore.CYAN + Style.BRIGHT + "=" * width)


def info(text: str) -> None:
    print(Fore.BLUE + "[*] " + Style.RESET_ALL + text)


def success(text: str) -> None:
    print(Fore.GREEN + "[+] " + Style.RESET_ALL + text)


def print_alert(alert_dict: dict) -> None:
    color = SEVERITY_COLOR.get(alert_dict["severity"], Fore.WHITE)
    sev = alert_dict["severity"].upper()
    print(
        color
        + f"[{sev}] "
        + Style.RESET_ALL
        + f"{alert_dict['category']:<12} "
        + color
        + alert_dict["message"]
    )
