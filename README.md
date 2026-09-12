# PhishLens TR/EN

PhishLens TR/EN is a local, explainable phishing-risk analyzer for Turkish and English message content.

The project uses deterministic heuristics rather than a remote model. It looks for social-engineering language and suspicious URL characteristics, then returns a bounded risk level with the signals that contributed to the result.

## What it analyzes

The current project focuses on two kinds of input:

- Message text in Turkish or English
- URL strings supplied as data

It combines language-level indicators with lexical URL checks and produces `LOW`, `MEDIUM` or `HIGH` guidance.

The analyzer does **not** visit the submitted URL.

## Why I built it

Phishing detection is a useful example of a problem where explainability matters. A risk label is more useful when the user can also see which signals caused it.

I also wanted to explore bilingual rules because urgency, credential requests and social-engineering phrases do not always translate cleanly between Turkish and English.

## Safety-oriented design

- Bounded input handling
- Deterministic rules
- No remote URL fetching
- No page rendering
- No credential submission
- No automatic blocking or takedown action
- No requirement to upload analyzed text to a third-party service

## How to interpret the result

A higher risk level means the supplied text or URL matched more of the implemented heuristics. It does not prove that the sender is malicious, and a low score does not prove that a message is safe.

The result should be used as an explainable review aid.

## Limitations

Rule-based phishing analysis can miss new wording, Unicode tricks, compromised legitimate domains and context-specific deception. Lexical URL analysis also cannot tell what content a page would serve because this project deliberately does not visit it.

## Possible next steps

Future work could include stronger Unicode normalization, a larger offline bilingual test corpus, more explainable URL decomposition and optional comparison against locally supplied allowlists.

## License

See [LICENSE](LICENSE).
