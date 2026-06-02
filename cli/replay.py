"""
Log replay CLI — runs historical JSONL log files through the detection engine
without requiring a live Kafka cluster.

Usage:
    python -m cli.replay --file logs/sample.jsonl
    python -m cli.replay --file logs/sample.jsonl --format table
    cat logs/sample.jsonl | python -m cli.replay --stdin
"""
import json
import sys
from typing import IO

import click

from engine.rule_engine import RuleEngine


@click.command()
@click.option("--file", "-f", "filepath", type=click.Path(exists=True), default=None,
              help="Path to a JSONL log file.")
@click.option("--stdin", "use_stdin", is_flag=True, default=False,
              help="Read JSONL from stdin.")
@click.option("--format", "fmt", type=click.Choice(["json", "table"]), default="table",
              show_default=True, help="Output format for alerts.")
@click.option("--rules-only", is_flag=True, default=False,
              help="Only print the rule name that fired, one per line.")
def replay(filepath: str, use_stdin: bool, fmt: str, rules_only: bool) -> None:
    """Replay a JSONL log file through the threat detection engine."""
    if not filepath and not use_stdin:
        click.echo("Provide --file or --stdin", err=True)
        sys.exit(1)

    engine = RuleEngine()
    total_events = 0
    total_alerts = 0

    source: IO
    if use_stdin:
        source = sys.stdin
    else:
        source = open(filepath)  # type: ignore[assignment]

    with source if use_stdin else open(filepath) as fh:  # type: ignore[arg-type]
        for lineno, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                click.echo(f"[WARN] line {lineno}: invalid JSON — skipped", err=True)
                continue

            total_events += 1
            alerts = engine.process(event)

            for alert in alerts:
                total_alerts += 1
                if rules_only:
                    click.echo(alert.rule_name)
                elif fmt == "json":
                    click.echo(json.dumps(alert.to_dict(), indent=2))
                else:
                    _print_table_row(alert)

    click.echo(
        f"\n--- Replay complete: {total_events} events processed, {total_alerts} alerts fired ---",
        err=True,
    )
    _print_rule_hits(engine.rule_hits)


def _print_table_row(alert) -> None:
    d = alert.to_dict()
    click.echo(
        f"[{d['severity'].upper():<8}] {d['rule_name']:<26} {d['timestamp']}  "
        f"alert_id={d['alert_id'][:8]}"
    )


def _print_rule_hits(hits: dict) -> None:
    click.echo("\nRule hit summary:", err=True)
    for rule, count in sorted(hits.items()):
        click.echo(f"  {rule:<26} {count}", err=True)


if __name__ == "__main__":
    replay()
