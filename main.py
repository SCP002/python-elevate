"""Example: restart this script with TrustedInstaller rights."""

import elevate


def main() -> None:
    elevate.elevate_to_trusted_installer()

    # Write your code below ...


if __name__ == "__main__":
    main()
