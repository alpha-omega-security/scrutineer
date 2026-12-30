# Governance

This document describes who makes decisions in the Scrutineer project and how. It covers the code, skills and documentation in the [alpha-omega-security/scrutineer](https://github.com/alpha-omega-security/scrutineer) repository.

## Project home

Scrutineer is hosted by [Alpha-Omega](https://alpha-omega.dev), which holds the GitHub organization, the project name and the project's infrastructure. Technical decisions, including what is merged and released, belong to the maintainers.

## Roles

- **Contributors:** anyone who opens or reviews an issue, discussion or pull request.
- **Area owners:** contributors who own a part of the repository. They are listed against those paths in [.github/CODEOWNERS](.github/CODEOWNERS), and review and approve pull requests that change their area.
- **Maintainers:** the people listed under [Current maintainers](#current-maintainers). They cut releases, make the decisions described under [Decision making](#decision-making), and own the default entry in CODEOWNERS.

The project keeps at least two active maintainers, so that no change depends on one person.

## Current maintainers

- Andrew Nesbitt ([@andrew](https://github.com/andrew))
- Alexandre Daubois ([@alexandre-daubois](https://github.com/alexandre-daubois))

## Contributing changes

Every pull request needs one approving review from someone who is not its author: a maintainer or, when every file it changes is inside one area, an owner of that area. The approval must come after the last change to the pull request. Once approved, the author may merge it. Automated dependency updates that pass CI, and changelog entries written when a release is cut, may be merged by a maintainer without a second review.

Changes to skills, prompts, threat-model handling or scan orchestration must link evidence that they do not make results worse, such as a run of the skill evals in [evals/](evals/README.md) comparing the change with the current version, or a candidate-scan result.

Changes to sandboxing, network egress, scan API tokens, authentication, remote access, or CI and release workflows need an approval from a maintainer, even when an area owner has already approved.

### AI-assisted contributions

AI-assisted contributions are welcome. Say in the pull request description when a substantial part of the change was generated with an AI tool. The author is responsible for the change: they must understand it, have tested it, and be able to answer review questions about it. Maintainers may close large pull requests that do not explain what they change and why, without a detailed review.

### Response times and stale pull requests

Maintainers aim to give every pull request a first response within 14 days. A pull request that has been waiting on its author for 30 days may be closed, or taken over by a maintainer who credits the original author. A closed pull request can be reopened at any time.

## Becoming an area owner or maintainer

Anyone with merged pull requests or reviews in an area can be nominated as its owner by a maintainer, in a pull request that updates CODEOWNERS. It is merged if no maintainer objects within 14 days.

Maintainers are nominated the same way, in a pull request that updates the list in this document, and need approval from a majority of the current maintainers.

## Stepping down

Anyone can step down from a role at any time by opening a pull request that removes them. Area owners and maintainers with no commits or reviews for 6 months are removed from their role, after a maintainer has checked with them. They can return through the normal nomination process.

## Decision making

Most decisions are made in pull requests, by their reviewers. Larger changes start as a [GitHub Discussion](https://github.com/alpha-omega-security/scrutineer/discussions), which stays open for at least 14 days before the maintainers decide. Larger changes include:

- changes to the project's scope or threat model
- multi-user or remote access
- adding or removing an agent backend
- changes to how findings are disclosed to upstream projects
- changes to the release scheme

Maintainers aim for consensus. When they cannot reach it, a majority of maintainers decides, and a tied vote means the proposal is not accepted. Decisions taken in a community call are recorded in the meeting notes and confirmed in the related GitHub issue, pull request or discussion, so that people who were not there can respond.

## Releases

Scrutineer uses calendar versioning (`vYYYY.MM.DD.N`) and releases about every two weeks. Any maintainer can cut a release. Changelog entries are written when a release is cut, as described in [CONTRIBUTING.md](CONTRIBUTING.md#changelog).

## Security

Report vulnerabilities in Scrutineer itself as described in [SECURITY.md](SECURITY.md), not in public issues.

## Code of conduct

Everyone taking part in the project follows the [Code of Conduct](CODE_OF_CONDUCT.md), which also says how to report a problem.

## Changing this document

Changes to this document are made by pull request. The pull request stays open for at least 14 days and needs approval from a majority of maintainers.
