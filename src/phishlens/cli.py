import argparse
import json

from .analyzer import analyze



def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--text", default="")
    parser.add_argument("--url", default="")
    parser.add_argument("--json", action="store_true")
    arguments = parser.parse_args()
    if not arguments.text and not arguments.url:
        parser.error("provide --text and/or --url")

    result = analyze(text=arguments.text, url=arguments.url)
    if arguments.json:
        print(json.dumps(result.as_dict(), ensure_ascii=False, indent=2))
    else:
        print(f"Risk: {result.risk} ({result.score}/100)")
        for finding in result.findings:
            print(f"- {finding.message} (+{finding.weight})")


if __name__ == "__main__":
    main()
