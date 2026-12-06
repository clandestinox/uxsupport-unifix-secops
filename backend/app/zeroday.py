# Watchlist CVEs con explotacion activa conocida (estilo CISA KEV)
KEV_CVES = {
    "CVE-2021-44228", "CVE-2021-45046", "CVE-2021-45105", "CVE-2021-44832",
    "CVE-2021-40438", "CVE-2022-22965", "CVE-2021-34473", "CVE-2021-34523",
    "CVE-2022-1388", "CVE-2021-26061", "CVE-2023-34362", "CVE-2023-4966",
    "CVE-2023-20198", "CVE-2024-20353", "CVE-2024-20359", "CVE-2024-21762",
    "CVE-2023-27997", "CVE-2024-23897", "CVE-2024-47575", "CVE-2025-0282",
    "CVE-2025-1974", "CVE-2025-31324", "CVE-2025-3248", "CVE-2024-23112",
    "CVE-2023-27992", "CVE-2022-47966", "CVE-2023-20887", "CVE-2024-3400",
    "CVE-2023-6875", "CVE-2022-37042", "CVE-2022-27924", "CVE-2022-41352",
    "CVE-2024-21412", "CVE-2023-35078", "CVE-2023-35082", "CVE-2021-20016",
    "CVE-2021-20038", "CVE-2023-44310", "CVE-2023-22515", "CVE-2023-22518",
    "CVE-2022-26134", "CVE-2021-26084", "CVE-2023-22527", "CVE-2022-3602",
    "CVE-2021-3156", "CVE-2021-4034", "CVE-2024-6387", "CVE-2022-0847",
    "CVE-2023-0386", "CVE-2024-1086", "CVE-2021-26855", "CVE-2021-27065",
    "CVE-2023-27350", "CVE-2023-3519", "CVE-2022-26152", "CVE-2024-5776",
    "CVE-2025-32433", "CVE-2023-42710", "CVE-2024-25600", "CVE-2024-4577",
    "CVE-2023-42504", "CVE-2024-55591", "CVE-2023-5678", "CVE-2024-2511",
    "CVE-2025-6018", "CVE-2025-6019", "CVE-2025-29053", "CVE-2025-22457",
    "CVE-2024-9474", "CVE-2024-9680", "CVE-2024-50623", "CVE-2024-55956",
    "CVE-2022-40982",
}


def classify_zero_day(cve_id, severity, fixed_version, published=None, max_days=14):
    if cve_id in KEV_CVES:
        return True
    if severity == "CRITICAL" and not fixed_version:
        return True
    try:
        if severity == "CRITICAL" and published is not None:
            import datetime as dt
            if dt.datetime.now(dt.timezone.utc) - published <= dt.timedelta(days=max_days):
                return True
    except Exception:
        pass
    return False
