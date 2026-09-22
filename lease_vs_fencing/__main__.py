"""Run the lease-versus-fencing walkthrough.

From the repository root:

    python3 -m lease_vs_fencing
"""

from __future__ import annotations

from lease_vs_fencing.scenarios import render_demo


def main() -> None:
    print(render_demo(), end="")


if __name__ == "__main__":
    main()
