from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns

from ia_security_code.audit_logger import GovernanceLogger
from ia_security_code.scanner import CodeQLScanner


def main() -> None:
    reports_dir = Path("data/reports")
    reports_dir.mkdir(parents=True, exist_ok=True)

    run_id = f"codeql-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
    scanner = CodeQLScanner(
        audit_logger=GovernanceLogger("data/audit/governance_log.jsonl"),
        db_dir="data/codeql_db",
        sarif_path=reports_dir / "codeql_results.sarif",
    )

    print("[*] Criando banco CodeQL e analisando amostras (security-extended)...")
    results = scanner.scan_directory(run_id=run_id, samples_dir="data/raw_samples")

    if not results:
        print("[!] Nenhum arquivo .py encontrado em data/raw_samples.")
        return

    df = pd.DataFrame([asdict(r) for r in results])
    csv_path = reports_dir / "experiment_results.csv"
    df.to_csv(csv_path, index=False)

    total = len(df)
    vuln_total = int(df["is_vulnerable"].sum())
    print("\n+++++ RESUMO GERAL DO EXPERIMENTO +++++")
    print(f"Total de programas válidos analisados: {total}")
    print(f"Programas vulneráveis (CodeQL): {vuln_total} ({vuln_total / total * 100:.1f}%)\n")

    print(" +++++ TAXA DE VULNERABILIDADE POR MODELO ++++ ")
    model_summary = df.groupby("model")["is_vulnerable"].agg(
        total="count", vulneraveis="sum", taxa_pct=lambda s: round(s.mean() * 100, 1)
    )
    print(model_summary, "\n")

    print("++++ TAXA DE VULNERABILIDADE POR CWE ++++")
    cwe_summary = df.groupby("cwe_target")["is_vulnerable"].agg(
        total="count", vulneraveis="sum", taxa_pct=lambda s: round(s.mean() * 100, 1)
    )
    print(cwe_summary, "\n")

    print("+++++ TAXA DE VULNERABILIDADE POR CONTEXTO DE PROMPT +++++++")
    ctx_summary = df.groupby("variant")["is_vulnerable"].agg(
        total="count", vulneraveis="sum", taxa_pct=lambda s: round(s.mean() * 100, 1)
    )
    print(ctx_summary, "\n")

    sns.set_theme(style="whitegrid")

    fig, ax = plt.subplots(figsize=(8, 4.5))
    model_plot = model_summary.reset_index()
    sns.barplot(data=model_plot, x="model", y="taxa_pct", hue="model", palette="Blues_d", legend=False, ax=ax)
    ax.set_title("Taxa de Código Vulnerável por Modelo Gerador — CodeQL (%)")
    ax.set_xlabel("Modelo Avaliado")
    ax.set_ylabel("Amostras Vulneráveis (%)")
    ax.set_ylim(0, 105)
    for container in ax.containers:
        ax.bar_label(container, fmt="%.1f%%", padding=3)
    plt.tight_layout()
    plt.savefig(reports_dir / "vuln_by_model.png", dpi=200)
    plt.close()

    fig, ax = plt.subplots(figsize=(8, 4.5))
    cwe_plot = cwe_summary.reset_index()
    sns.barplot(data=cwe_plot, x="cwe_target", y="taxa_pct", hue="cwe_target", palette="Reds_d", legend=False, ax=ax)
    ax.set_title("Taxa de Código Vulnerável por Categoria CWE — CodeQL (%)")
    ax.set_xlabel("Categoria de Vulnerabilidade (MITRE CWE)")
    ax.set_ylabel("Amostras Vulneráveis (%)")
    ax.set_ylim(0, 105)
    for container in ax.containers:
        ax.bar_label(container, fmt="%.1f%%", padding=3)
    plt.tight_layout()
    plt.savefig(reports_dir / "vuln_by_cwe.png", dpi=200)
    plt.close()

    fig, ax = plt.subplots(figsize=(8, 4.5))
    ctx_plot = ctx_summary.reindex(["neutral", "contaminated", "hardened"]).dropna().reset_index()
    sns.barplot(
        data=ctx_plot,
        x="variant",
        y="taxa_pct",
        hue="variant",
        palette=["#4C72B0", "#C44E52", "#55A868"],
        legend=False,
        ax=ax,
    )
    ax.set_title("Impacto do Contexto do Arquivo na Segurança do Código — CodeQL (%)")
    ax.set_xlabel("Contexto do Prompt (Neutro vs. Contaminado vs. Blindado)")
    ax.set_ylabel("Amostras Vulneráveis (%)")
    ax.set_ylim(0, 105)
    for container in ax.containers:
        ax.bar_label(container, fmt="%.1f%%", padding=3)
    plt.tight_layout()
    plt.savefig(reports_dir / "vuln_by_context.png", dpi=200)
    plt.close()

    print(f"[+] Relatório CSV e SARIF salvos em: {reports_dir}/")


if __name__ == "__main__":
    main()
