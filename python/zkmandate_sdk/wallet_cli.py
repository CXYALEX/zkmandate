"""Click-based CLI for the zkmandate wallet."""

import json
import sys

try:
    import click
except ImportError:
    print("click not installed. Run: pip install click", file=sys.stderr)
    sys.exit(1)

from .wallet import Wallet
from .cli_bridge import CLIBridge


@click.group()
@click.option("--wallet-path", default="~/.zkmandate/wallet.json", help="Path to wallet state file")
@click.pass_context
def cli(ctx, wallet_path):
    """zkmandate wallet CLI."""
    ctx.ensure_object(dict)
    ctx.obj["wallet_path"] = wallet_path


@cli.command()
@click.pass_context
def init(ctx):
    """Initialize a new wallet and register a user identity."""
    wallet = Wallet(db_path=ctx.obj["wallet_path"])
    did = wallet.register_user()
    params = wallet.setup_system()
    click.echo(f"Wallet initialized.")
    click.echo(f"DID: {did}")
    click.echo(f"System params: {params.get('threshold', 'N/A')} threshold committee")


@cli.command()
@click.pass_context
def status(ctx):
    """Show wallet status."""
    wallet = Wallet(db_path=ctx.obj["wallet_path"])
    click.echo(f"DID: {wallet.did or 'Not registered'}")
    click.echo(f"Public Key: {wallet.user_pk or 'N/A'}")
    if wallet.system_params:
        click.echo(f"System: {wallet.system_params.get('num_attrs', '?')} attrs, {wallet.system_params.get('threshold', '?')} committee")


@cli.command()
@click.argument("intent_json")
@click.pass_context
def approve(ctx, intent_json):
    """Evaluate an intent against the wallet's policy."""
    wallet = Wallet(db_path=ctx.obj["wallet_path"])
    intent = json.loads(intent_json)
    decision = wallet.approve_intent(intent)
    click.echo(f"Decision: {decision.value}")


def main():
    cli()


if __name__ == "__main__":
    main()
