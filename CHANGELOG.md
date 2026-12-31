# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).



## [1.17.3](https://github.com/huntridge-labs/argus/compare/1.17.2...1.17.3) (2026-12-31)

### Bug Fixes

* **ci:** warn when a vendor moves a tag we pin by digest ([#776](https://github.com/huntridge-labs/argus/issues/776)) ([d166a52](https://github.com/huntridge-labs/argus/commit/d166a5252440466c701a461b956c283e8f794d43))
* **deps:** bump js-yaml to 4.3.3 for CVE-2026-162278 ([#777](https://github.com/huntridge-labs/argus/issues/777)) ([f6fd039](https://github.com/huntridge-labs/argus/commit/f6fd039dc5379d60d9045e5baeee5a236f13974b))

### Security Tools

* **deps:** Update ghcr.io/google/osv-scanner Docker tag to v2.8.1 ([#704](https://github.com/huntridge-labs/argus/issues/704)) ([11de197](https://github.com/huntridge-labs/argus/commit/11de1970abedf544077e6f2a1d8c8d0b13ef3384))

### Dependencies

* **deps:** bump the docker-all group across 2 directories with 3 updates ([#770](https://github.com/huntridge-labs/argus/issues/770)) ([e0b45a3](https://github.com/huntridge-labs/argus/commit/e0b45a3653b96513e51e0e37e0b8f166fa970347))
* **deps:** bump the npm-minor-patch group with 2 updates ([#769](https://github.com/huntridge-labs/argus/issues/769)) ([81de82d](https://github.com/huntridge-labs/argus/commit/81de82d8299ebc75285636e427747298cfabe143))
* **deps:** Update ci-tool-pins ([#767](https://github.com/huntridge-labs/argus/issues/767)) ([7aa7aa2](https://github.com/huntridge-labs/argus/commit/7aa7aa271da0c38379bc0cb156c848e4f5ff2924))
* **deps:** Update cli-scanners to v0.124.0 ([#771](https://github.com/huntridge-labs/argus/issues/771)) ([ff0590b](https://github.com/huntridge-labs/argus/commit/ff0590ba7a235d73a4895c751f2fe0c500db76a2))
* **deps:** Update container-images ([#772](https://github.com/huntridge-labs/argus/issues/772)) ([2478cb0](https://github.com/huntridge-labs/argus/commit/2478cb0abb9b6331ad212b35cf0d2d351f8c2118))
* **deps:** Update github-actions-minor-patch ([#701](https://github.com/huntridge-labs/argus/issues/701)) ([71c3ec2](https://github.com/huntridge-labs/argus/commit/71c3ec253cc68a2627c728b5fa92ac4b1d2aeb4b))
* **deps:** Update python-deps ([#768](https://github.com/huntridge-labs/argus/issues/768)) ([81fabe4](https://github.com/huntridge-labs/argus/commit/81fabe47ae74b7863bd897277f73f3bc0aa05a1e))


## [1.17.2](https://github.com/huntridge-labs/argus/compare/1.17.1...1.17.2) (2026-12-24)

### Bug Fixes

* **engine:** keep the scan output temp dir private to the user ([#694](https://github.com/huntridge-labs/argus/issues/694)) ([c532da3](https://github.com/huntridge-labs/argus/commit/c532da3d72164670ce3a97e8ff5e6b9d6296bf9d))
* **scanners:** mark trivy and grype as failed when they write no report ([#696](https://github.com/huntridge-labs/argus/issues/696)) ([e859a49](https://github.com/huntridge-labs/argus/commit/e859a49e778e7e5b04f83a2d65cd8cbb5b18dd09)), closes [#695](https://github.com/huntridge-labs/argus/issues/695)
* **scanners:** never report a clean result when a tool failed ([#698](https://github.com/huntridge-labs/argus/issues/698)) ([0049949](https://github.com/huntridge-labs/argus/commit/0049949685d87e8e2bc41458ae5ca12ac0338f28)), closes [#697](https://github.com/huntridge-labs/argus/issues/697)

### Security Tools

* **deps:** Update dependency opengrep to v2.2.0 ([#703](https://github.com/huntridge-labs/argus/issues/703)) ([cbda27c](https://github.com/huntridge-labs/argus/commit/cbda27c1f951066264c90e61975df7a92d2292b1))

### Dependencies

* **deps:** Refresh Python lockfile (uv.lock) ([#706](https://github.com/huntridge-labs/argus/issues/706)) ([a62b5bb](https://github.com/huntridge-labs/argus/commit/a62b5bbd823d7ba446a3f77e90c5c520ea81eff1))
* **deps:** Update ci-tool-pins ([#700](https://github.com/huntridge-labs/argus/issues/700)) ([6f8a0b6](https://github.com/huntridge-labs/argus/commit/6f8a0b6aafc2de6e0aaf623ccc144e8f0805611e))
* **deps:** Update cli-scanners to v1.58.0 ([#702](https://github.com/huntridge-labs/argus/issues/702)) ([1d4197f](https://github.com/huntridge-labs/argus/commit/1d4197ff4b62f394340f98c0eed2f1057268a83a))
* **deps:** update es-toolkit to 1.54.0 in the lockfile ([#708](https://github.com/huntridge-labs/argus/issues/708)) ([9009e7d](https://github.com/huntridge-labs/argus/commit/9009e7d901ed4c882fc48d0f28a6112662fd9991)), closes [#707](https://github.com/huntridge-labs/argus/issues/707)
* **deps:** Update python-deps ([#705](https://github.com/huntridge-labs/argus/issues/705)) ([0e27969](https://github.com/huntridge-labs/argus/commit/0e279698a04670af324021fa992863c09fd98c08))


## [1.17.1](https://github.com/huntridge-labs/argus/compare/1.17.0...1.17.1) (2026-12-22)

### Bug Fixes

* **ci:** let Renovate update ghcr.io scanner images again ([#689](https://github.com/huntridge-labs/argus/issues/689)) ([cd399e5](https://github.com/huntridge-labs/argus/commit/cd399e54bbe35b856b1cd21c57bb45ff5bb26f6b)), closes [#688](https://github.com/huntridge-labs/argus/issues/688), references [#688](https://github.com/huntridge-labs/argus/issues/688)
* **deps:** bump PyYAML to 6.0.5 and pin CI installs ([#685](https://github.com/huntridge-labs/argus/issues/685)) ([d17b993](https://github.com/huntridge-labs/argus/commit/d17b9939f1cb231bf910063f871c2750b5de17fe)), closes [#684](https://github.com/huntridge-labs/argus/issues/684), references [#684](https://github.com/huntridge-labs/argus/issues/684)
* **viewer:** escape scan text in browser templates ([#683](https://github.com/huntridge-labs/argus/issues/683)) ([5a3c41a](https://github.com/huntridge-labs/argus/commit/5a3c41a70013ec5078fcd1788821f19d83eea9bf)), closes [#682](https://github.com/huntridge-labs/argus/issues/682)

### Security Tools

* **deps:** Update bridgecrew/checkov Docker tag to v3.4.15 ([#686](https://github.com/huntridge-labs/argus/issues/686)) ([0c0e6df](https://github.com/huntridge-labs/argus/commit/0c0e6df243835e08120ef2a8646e6d56b725fde1))
* **deps:** update promptfoo to 0.128.0 ([#693](https://github.com/huntridge-labs/argus/issues/693)) ([564dba7](https://github.com/huntridge-labs/argus/commit/564dba7cddbf89aa323d1b567b5dbc6e8736f980)), closes [#691](https://github.com/huntridge-labs/argus/issues/691)
* **deps:** update tflint, osv-scanner and ZAP images ([#692](https://github.com/huntridge-labs/argus/issues/692)) ([c83c240](https://github.com/huntridge-labs/argus/commit/c83c2401d1d5c6a3f83f4bbf7983fca2e03f3226)), closes [#690](https://github.com/huntridge-labs/argus/issues/690)

### Dependencies

* **deps:** bump python ([#681](https://github.com/huntridge-labs/argus/issues/681)) ([8295ffe](https://github.com/huntridge-labs/argus/commit/8295ffe9791f44083cf475697b55e1f1833485c5))
* **deps:** bump the npm-minor-patch group with 2 updates ([#680](https://github.com/huntridge-labs/argus/issues/680)) ([24e2bbf](https://github.com/huntridge-labs/argus/commit/24e2bbf158ae1e7ec679849491ff0180fc6d4357))
* **deps:** Update dependency pip to v26.3.1 ([#687](https://github.com/huntridge-labs/argus/issues/687)) ([193caa0](https://github.com/huntridge-labs/argus/commit/193caa08deec2b5e015e719a240be24220dc7cfe))


## [1.17.0](https://github.com/huntridge-labs/argus/compare/1.16.1...1.17.0) (2026-12-15)

### Features

* **guarddog:** add GuardDog malicious-package scanner with container fallback ([#640](https://github.com/huntridge-labs/argus/issues/640)) ([ea8f6fd](https://github.com/huntridge-labs/argus/commit/ea8f6fdd320054ba60ac66fcf6a58907501f74bf)), closes [#638](https://github.com/huntridge-labs/argus/issues/638), references [#366](https://github.com/huntridge-labs/argus/issues/366) [#638](https://github.com/huntridge-labs/argus/issues/638)
* **viewer:** visual refresh for argus view browser ([#666](https://github.com/huntridge-labs/argus/issues/666)) ([e8a813c](https://github.com/huntridge-labs/argus/commit/e8a813ceb65ab53d4f85aa1244d985e92cbef8c4)), closes [#665](https://github.com/huntridge-labs/argus/issues/665), references [#665](https://github.com/huntridge-labs/argus/issues/665)

### Bug Fixes

* **containers:** re-pin clamav/clamav:1.5.5 after upstream rebuild ([#676](https://github.com/huntridge-labs/argus/issues/676)) ([afaba09](https://github.com/huntridge-labs/argus/commit/afaba0949516f1ef1dc0883d5a94694bc2eec5a4)), closes [#675](https://github.com/huntridge-labs/argus/issues/675)
* **docker:** install actionlint from Alpine to pick up Go security fixes ([#664](https://github.com/huntridge-labs/argus/issues/664)) ([88b4e56](https://github.com/huntridge-labs/argus/commit/88b4e5617499ffe6af5658f7c83caed553871015)), closes [#663](https://github.com/huntridge-labs/argus/issues/663), references [#663](https://github.com/huntridge-labs/argus/issues/663)

### Security Tools

* **deps:** Update dependency ubuntu to v26 ([#679](https://github.com/huntridge-labs/argus/issues/679)) ([18eab3a](https://github.com/huntridge-labs/argus/commit/18eab3a95dc06556d471abcc57f7b1e659d5f7b3)), references [rhysd/actionlint#682](https://github.com/rhysd/actionlint/issues/682)

### Dependencies

* **deps:** bump alpine ([#674](https://github.com/huntridge-labs/argus/issues/674)) ([8497b30](https://github.com/huntridge-labs/argus/commit/8497b303164196159a8563d1658a30ab2d17aaf6))
* **deps:** bump release-it ([#673](https://github.com/huntridge-labs/argus/issues/673)) ([7dc4904](https://github.com/huntridge-labs/argus/commit/7dc4904d0204a4a9570c93705c4b591c91815682))
* **deps:** bump the npm-major group across 1 directory with 2 updates ([#672](https://github.com/huntridge-labs/argus/issues/672)) ([f92d313](https://github.com/huntridge-labs/argus/commit/f92d313ae11d4b4be6b43d060ad49de11732b576))
* **deps:** Update cli-scanners to v0.77.0 ([#670](https://github.com/huntridge-labs/argus/issues/670)) ([b34dd4d](https://github.com/huntridge-labs/argus/commit/b34dd4db73ec057c97515cebefb1e1598aa55b67))
* **deps:** Update container-images ([#668](https://github.com/huntridge-labs/argus/issues/668)) ([35ccc7e](https://github.com/huntridge-labs/argus/commit/35ccc7e3b6c9ed5e7d731e659c59bf11f2f26da5))
* **deps:** Update github-actions-minor-patch ([#623](https://github.com/huntridge-labs/argus/issues/623)) ([2ce3c79](https://github.com/huntridge-labs/argus/commit/2ce3c798f9f9badd732560a1fc301e24401e5ce7))
* **deps:** Update github-actions-minor-patch ([#667](https://github.com/huntridge-labs/argus/issues/667)) ([5527f35](https://github.com/huntridge-labs/argus/commit/5527f354798873b2b0e4e6f9898b21c08567244a))
* **deps:** Update python-deps ([#671](https://github.com/huntridge-labs/argus/issues/671)) ([1c53fa0](https://github.com/huntridge-labs/argus/commit/1c53fa0075ad7cebcbb6d1fb92c328baac512e27))
* **deps:** Update tool-versions ([#678](https://github.com/huntridge-labs/argus/issues/678)) ([d3601ff](https://github.com/huntridge-labs/argus/commit/d3601ffbb43378b60ac0e8e8c9e6c13b07e9bac7))


## [1.16.1](https://github.com/huntridge-labs/argus/compare/1.16.0...1.16.1) (2026-12-08)

### Bug Fixes

* **containers:** pin shellcheck to v0.12.0 instead of :stable ([#662](https://github.com/huntridge-labs/argus/issues/662)) ([67efc4a](https://github.com/huntridge-labs/argus/commit/67efc4a8decb6d0c821917ed54a7440fb9ae8f74)), closes [#661](https://github.com/huntridge-labs/argus/issues/661)

### Dependencies

* **deps:** bump the npm-minor-patch group across 1 directory with 2 updates ([#660](https://github.com/huntridge-labs/argus/issues/660)) ([0dcd40b](https://github.com/huntridge-labs/argus/commit/0dcd40bb56b2a524c85ef2fb34bc1fab3a8e39da))
* **deps:** Update container-images ([#659](https://github.com/huntridge-labs/argus/issues/659)) ([d7b6470](https://github.com/huntridge-labs/argus/commit/d7b64709bb756d0865fae798a37f4a2b01726573))
* **deps:** Update dependency filelock to v4.3.0 [SECURITY] ([#658](https://github.com/huntridge-labs/argus/issues/658)) ([830f311](https://github.com/huntridge-labs/argus/commit/830f311bde522c92b806a6eceb85a4afd9baadc6))


## [1.16.0](https://github.com/huntridge-labs/argus/compare/1.15.2-rc.0...1.16.0) (2026-12-02)

### Features

* **config:** one declaration of argus.yml keys drives validate and the editor schema ([#622](https://github.com/huntridge-labs/argus/issues/622)) ([#627](https://github.com/huntridge-labs/argus/issues/627)) ([214b93c](https://github.com/huntridge-labs/argus/commit/214b93ce004197bc96c499a6bb5fa2b101505ae0))

### Bug Fixes

* **ci:** treat a registry timeout as transient in check_container_images ([#626](https://github.com/huntridge-labs/argus/issues/626)) ([96866f5](https://github.com/huntridge-labs/argus/commit/96866f5f874f1d4231c7919a0a88182d40f9d062)), closes [#625](https://github.com/huntridge-labs/argus/issues/625)
* **cli:** container and ZAP scans honour argus.yml severity thresholds ([#637](https://github.com/huntridge-labs/argus/issues/637)) ([#642](https://github.com/huntridge-labs/argus/issues/642)) ([ecd8f45](https://github.com/huntridge-labs/argus/commit/ecd8f45da9a2004090a115360b23f58727e9e538)), closes [#628](https://github.com/huntridge-labs/argus/issues/628), references [#628](https://github.com/huntridge-labs/argus/issues/628) [#636](https://github.com/huntridge-labs/argus/issues/636)
* **config:** apply per-scanner severity_threshold to the exit code ([#628](https://github.com/huntridge-labs/argus/issues/628)) ([#636](https://github.com/huntridge-labs/argus/issues/636)) ([58e7a2c](https://github.com/huntridge-labs/argus/commit/58e7a2ce7d583f0209138104c7cdb9938f44d00e))
* **config:** warn on unknown keys inside declared object options ([#643](https://github.com/huntridge-labs/argus/issues/643)) ([#644](https://github.com/huntridge-labs/argus/issues/644)) ([8ff92fe](https://github.com/huntridge-labs/argus/commit/8ff92fe55a192e093916a5887040c8059b990580))
* **deps:** restore pnpm's 24-hour release cooldown ([#532](https://github.com/huntridge-labs/argus/issues/532)) ([#645](https://github.com/huntridge-labs/argus/issues/645)) ([86f9c6a](https://github.com/huntridge-labs/argus/commit/86f9c6ae7866b6dd9f8b98d0ac53ccfc311c6c1f))
* **deps:** restore pnpm's 24-hour release cooldown ([#532](https://github.com/huntridge-labs/argus/issues/532)) ([#645](https://github.com/huntridge-labs/argus/issues/645)) ([5b51f54](https://github.com/huntridge-labs/argus/commit/5b51f544f850100bfb8a7a699ab07f9161ab05f2))
* use / in check_version_refs paths on every OS ([#620](https://github.com/huntridge-labs/argus/issues/620)) ([9afcbc2](https://github.com/huntridge-labs/argus/commit/9afcbc2aefa66f85f5cf2d40fa21bed4ed31683e)), closes [#617](https://github.com/huntridge-labs/argus/issues/617)
* warn on uncheckable dead-rule patterns and fix release preview label ([#572](https://github.com/huntridge-labs/argus/issues/572)) ([9e6ecaa](https://github.com/huntridge-labs/argus/commit/9e6ecaabbafd86858929f6aef5eaeabbfdb195ee)), closes [#571](https://github.com/huntridge-labs/argus/issues/571), references [#571](https://github.com/huntridge-labs/argus/issues/571)

### Security Tools

* **deps:** Update bridgecrew/checkov Docker tag to v3.4.11 ([#624](https://github.com/huntridge-labs/argus/issues/624)) ([4e65424](https://github.com/huntridge-labs/argus/commit/4e6542439020ad1cc42601ca5b71f36a2326490f))

### Dependencies

* **deps:** bump release-it ([#618](https://github.com/huntridge-labs/argus/issues/618)) ([099949f](https://github.com/huntridge-labs/argus/commit/099949f9ec4101110365aec6bf02e912446b8840))
* **deps:** Update dependency pyyaml to v6.0.4 ([#614](https://github.com/huntridge-labs/argus/issues/614)) ([084cea3](https://github.com/huntridge-labs/argus/commit/084cea39bac2d443ae18b5e2a7f95d1b4b16236d))
* **deps:** Update python-deps ([#615](https://github.com/huntridge-labs/argus/issues/615)) ([f1449a6](https://github.com/huntridge-labs/argus/commit/f1449a6b7ca43aa86b00859cc43b6f4a786c0ece))


### Documentation

* **config:** describe the containers port keys and reject duplicate markers ([#646](https://github.com/huntridge-labs/argus/issues/646)) ([#647](https://github.com/huntridge-labs/argus/issues/647)) ([9c8036e](https://github.com/huntridge-labs/argus/commit/9c8036eb8cce7281a678496472c5a99664118b95))
* **config:** generate the key tables in config-reference.md ([#622](https://github.com/huntridge-labs/argus/issues/622)) ([#641](https://github.com/huntridge-labs/argus/issues/641)) ([7e21d24](https://github.com/huntridge-labs/argus/commit/7e21d241663a2d67a83bd49508be9be05a07936a))
* layer the scanner, config and Docker troubleshooting docs ([#556](https://github.com/huntridge-labs/argus/issues/556)) ([#621](https://github.com/huntridge-labs/argus/issues/621)) ([e4770c1](https://github.com/huntridge-labs/argus/commit/e4770c193095b993012fa33d86db49cc91b241a2)), references [#622](https://github.com/huntridge-labs/argus/issues/622)

### Continuous Integration

* **release:** sign release commits and tags with an SSH key ([#619](https://github.com/huntridge-labs/argus/issues/619)) ([0392d8f](https://github.com/huntridge-labs/argus/commit/0392d8f9816b8443b38719cd41ae77f95d124e7e)), closes [#616](https://github.com/huntridge-labs/argus/issues/616), references [#616](https://github.com/huntridge-labs/argus/issues/616)

## [1.15.2-rc.0](https://github.com/huntridge-labs/argus/compare/1.15.1...1.15.2-rc.0) (2026-11-30)

### Bug Fixes

* **ci:** skip the container summary on cancelled runs ([#612](https://github.com/huntridge-labs/argus/issues/612)) ([cfc51ab](https://github.com/huntridge-labs/argus/commit/cfc51ab2254fd30c090183e364a0ee8af3cc430d)), closes [#610](https://github.com/huntridge-labs/argus/issues/610)
* **release:** stamp the release version into the CLI image ([#597](https://github.com/huntridge-labs/argus/issues/597)) ([6cf824b](https://github.com/huntridge-labs/argus/commit/6cf824b00d591e1fafeb9589aa2e1acb0ac89c23)), closes [#596](https://github.com/huntridge-labs/argus/issues/596)

### Documentation

* **adr:** build images on merge to main, promote them at release ([#603](https://github.com/huntridge-labs/argus/issues/603)) ([27b4dfa](https://github.com/huntridge-labs/argus/commit/27b4dfab3287e747dabab5021204c5b270714c7b)), references [#598](https://github.com/huntridge-labs/argus/issues/598)

### Continuous Integration

* build and push images on merge to main ([#604](https://github.com/huntridge-labs/argus/issues/604)) ([0026628](https://github.com/huntridge-labs/argus/commit/0026628a2d7e8019d88b48fe910f57c94c8e637b)), closes [#599](https://github.com/huntridge-labs/argus/issues/599)
* **build-images:** reuse tags from the nearest built commit ([#613](https://github.com/huntridge-labs/argus/issues/613)) ([0060ae3](https://github.com/huntridge-labs/argus/commit/0060ae30664d023f4be6a9cd3679a063e9f4589d)), closes [#611](https://github.com/huntridge-labs/argus/issues/611)
* cancel superseded PR runs in five workflows ([#589](https://github.com/huntridge-labs/argus/issues/589)) ([ffaa223](https://github.com/huntridge-labs/argus/commit/ffaa223e5be75bd9e612d04bf5fcda2b88370039))
* **ghcr-prune:** prune sha- tags and unreferenced untagged versions ([#605](https://github.com/huntridge-labs/argus/issues/605)) ([a40f3ab](https://github.com/huntridge-labs/argus/commit/a40f3ab56f9eebe91a4c98042fbbfea628c6e264)), closes [#608](https://github.com/huntridge-labs/argus/issues/608)
* **release:** promote merge-built images instead of rebuilding ([#606](https://github.com/huntridge-labs/argus/issues/606)) ([9d7cc62](https://github.com/huntridge-labs/argus/commit/9d7cc624fb7e2ef326fc47d724ca23e91c3e2b33)), closes [#600](https://github.com/huntridge-labs/argus/issues/600), references [#600](https://github.com/huntridge-labs/argus/issues/600)
* **release:** stamp the CLI version as a layer on the promoted image ([#607](https://github.com/huntridge-labs/argus/issues/607)) ([8fb66ba](https://github.com/huntridge-labs/argus/commit/8fb66bab32f44402bfc514bdf821f92279252318)), closes [#601](https://github.com/huntridge-labs/argus/issues/601)
* run oldest and newest Python on PRs, full matrix nightly ([#591](https://github.com/huntridge-labs/argus/issues/591)) ([74c12ab](https://github.com/huntridge-labs/argus/commit/74c12abe02d6c62946e6b40e0197e1e14b6a17ae))
* stop re-running PR checks on push to main, add merge_group ([#594](https://github.com/huntridge-labs/argus/issues/594)) ([5728c4e](https://github.com/huntridge-labs/argus/commit/5728c4e3df02385aacf77835958f224f4e85ad8d))

## [1.15.1](https://github.com/huntridge-labs/argus/compare/1.15.1-rc.0...1.15.1) (2026-11-29)

### Bug Fixes

* **containers:** pin eslint to a semver tag instead of :latest ([#587](https://github.com/huntridge-labs/argus/issues/587)) ([596455e](https://github.com/huntridge-labs/argus/commit/596455e06a689c2b66ba575b5b590a3f1ba750de)), closes [#586](https://github.com/huntridge-labs/argus/issues/586)
* **release:** stop the action ref bump at quotes and placeholders ([#583](https://github.com/huntridge-labs/argus/issues/583)) ([b8d8b1e](https://github.com/huntridge-labs/argus/commit/b8d8b1e1b00abefdb50ce59d6f22202b3aecdb20)), closes [#582](https://github.com/huntridge-labs/argus/issues/582)

### Security Tools

* **deps:** Update bridgecrew/checkov Docker tag to v3.4.6 ([#576](https://github.com/huntridge-labs/argus/issues/576)) ([5ec178d](https://github.com/huntridge-labs/argus/commit/5ec178d1b874ae62af63a1857239df78705dedc4))

### Dependencies

* **deps:** bump the docker-all group across 2 directories with 2 updates ([#578](https://github.com/huntridge-labs/argus/issues/578)) ([98b0162](https://github.com/huntridge-labs/argus/commit/98b0162e326accb230a04ac6bbe2ba6c0f6c7e86))
* **deps:** Update cli-scanners ([#579](https://github.com/huntridge-labs/argus/issues/579)) ([7f4e2d6](https://github.com/huntridge-labs/argus/commit/7f4e2d68d575113fd2615dddd402ba7bad31b729))
* **deps:** Update github-actions-minor-patch ([#577](https://github.com/huntridge-labs/argus/issues/577)) ([fc2ca21](https://github.com/huntridge-labs/argus/commit/fc2ca214f73c9eb79d1e5fb7eedce7d806929c9d))
* **deps:** Update python-deps ([#580](https://github.com/huntridge-labs/argus/issues/580)) ([ce002ce](https://github.com/huntridge-labs/argus/commit/ce002ced17a87957352a22707707336fe7697663))

### Maintenance

* **opengrep:** update to 2.0.0 and use its static Linux binary ([#585](https://github.com/huntridge-labs/argus/issues/585)) ([6b6efd1](https://github.com/huntridge-labs/argus/commit/6b6efd16ed77a20fc3b150612c84deeeecfb3f3b)), closes [#584](https://github.com/huntridge-labs/argus/issues/584), references [#581](https://github.com/huntridge-labs/argus/issues/581) [#584](https://github.com/huntridge-labs/argus/issues/584)


### Documentation

* generate .ai/index.yaml locally and fail CI on stale context ([#575](https://github.com/huntridge-labs/argus/issues/575)) ([34f0d35](https://github.com/huntridge-labs/argus/commit/34f0d35b3e90694d8f2e8de4cc482c17b8eb105c)), closes [#555](https://github.com/huntridge-labs/argus/issues/555)

## [1.15.1-rc.0](https://github.com/huntridge-labs/argus/compare/1.15.0...1.15.1-rc.0) (2026-11-23)

### Bug Fixes

* **cli:** sync trivy/grype/syft pins and group them in Renovate ([#562](https://github.com/huntridge-labs/argus/issues/562)) ([2674ce4](https://github.com/huntridge-labs/argus/commit/2674ce4affe9a389c3751537aea0918023ffd0e7)), closes [#561](https://github.com/huntridge-labs/argus/issues/561), references [#550](https://github.com/huntridge-labs/argus/issues/550) [#561](https://github.com/huntridge-labs/argus/issues/561)
* **containers:** re-pin clamav/clamav:1.5.4 after Nov 16 upstream rebuild ([#560](https://github.com/huntridge-labs/argus/issues/560)) ([d9df5ac](https://github.com/huntridge-labs/argus/commit/d9df5ac9366eb995ee1bf1e599e1796996afc78a))
* **osv:** classify automatic scans without packages consistently ([aefa608](https://github.com/huntridge-labs/argus/commit/aefa6084b5386369b896a9bf5d698688150fbaeb))
* release-it never bumps the version in .ai/context.yaml ([#566](https://github.com/huntridge-labs/argus/issues/566)) ([fb24dc0](https://github.com/huntridge-labs/argus/commit/fb24dc03ed041a1ea961897811270ec20a5d3a7b)), closes [#557](https://github.com/huntridge-labs/argus/issues/557), references [#548](https://github.com/huntridge-labs/argus/issues/548)
* **release:** forward prerelease arguments through pnpm ([#574](https://github.com/huntridge-labs/argus/issues/574)) ([7d61952](https://github.com/huntridge-labs/argus/commit/7d61952d99636fe4fc33be06d0aa21c36db675e9))

### Dependencies

* **deps:** bump alpine ([#551](https://github.com/huntridge-labs/argus/issues/551)) ([199ce2e](https://github.com/huntridge-labs/argus/commit/199ce2e938289f914611d56002de6633a1454979))
* **deps:** Update container-images ([bed6624](https://github.com/huntridge-labs/argus/commit/bed6624f8a9ff09eb8251c195ecaf3e542949a39))
* **deps:** Update container-images ([#563](https://github.com/huntridge-labs/argus/issues/563)) ([d3ced8c](https://github.com/huntridge-labs/argus/commit/d3ced8c04a8d9b4ba73932f2e84d4e37803a8e61))
* **deps:** Update dependency pip to v26.3 ([#564](https://github.com/huntridge-labs/argus/issues/564)) ([33cf6ab](https://github.com/huntridge-labs/argus/commit/33cf6ab51fca3709174d7d447434e7ba2c8e8ff1))
* **deps:** Update github-actions-minor-patch ([9950d64](https://github.com/huntridge-labs/argus/commit/9950d640a7a239e9e7d10df5fe1b270f827cc22c))


### Documentation

* layered architecture page with generated pipeline diagrams ([#565](https://github.com/huntridge-labs/argus/issues/565)) ([4fe8454](https://github.com/huntridge-labs/argus/commit/4fe8454a59b9437702af1980f8f4549f30a25e25)), closes [#554](https://github.com/huntridge-labs/argus/issues/554), references [#548](https://github.com/huntridge-labs/argus/issues/548)
* move the ADR how-to out of AGENTS.md ([#569](https://github.com/huntridge-labs/argus/issues/569)) ([402d937](https://github.com/huntridge-labs/argus/commit/402d937fe1192341b89eb6ece04275878b2a9808)), closes [#558](https://github.com/huntridge-labs/argus/issues/558), references [#548](https://github.com/huntridge-labs/argus/issues/548) [#558](https://github.com/huntridge-labs/argus/issues/558)
* slim AGENTS.md to rules, invariants and a routing table ([#553](https://github.com/huntridge-labs/argus/issues/553)) ([d6d1704](https://github.com/huntridge-labs/argus/commit/d6d1704b6e9d7db8fa6530bd4e2f9be83cfa4a1c)), references [#548](https://github.com/huntridge-labs/argus/issues/548) [#552](https://github.com/huntridge-labs/argus/issues/552)

## [1.15.0](https://github.com/huntridge-labs/argus/compare/1.14.2...1.15.0) (2026-11-10)

### Features

* **release:** publish a signed runtime-only SBOM for the PyPI wheel ([#529](https://github.com/huntridge-labs/argus/issues/529)) ([c5f93a1](https://github.com/huntridge-labs/argus/commit/c5f93a17eda5065fa12483e0d37f533dcb44c02e)), closes [#528](https://github.com/huntridge-labs/argus/issues/528), references [#528](https://github.com/huntridge-labs/argus/issues/528)

### Bug Fixes

* **containers:** re-pin clamav/clamav:1.5.4 after Nov 9 upstream rebuild ([#543](https://github.com/huntridge-labs/argus/issues/543)) ([be87cd3](https://github.com/huntridge-labs/argus/commit/be87cd3779a29a098add4588488446e255d2c352)), closes [#542](https://github.com/huntridge-labs/argus/issues/542)
* **sbom:** name the OS when a purl's distro is a bare version ([#517](https://github.com/huntridge-labs/argus/issues/517)) ([f90f5a4](https://github.com/huntridge-labs/argus/commit/f90f5a40271b589fdf1fd449fcc25d02068d88d1)), closes [#516](https://github.com/huntridge-labs/argus/issues/516), references [#516](https://github.com/huntridge-labs/argus/issues/516)
* **zap:** re-pin zaproxy:2.17.0 after upstream re-pushed the tag ([#537](https://github.com/huntridge-labs/argus/issues/537)) ([0a63190](https://github.com/huntridge-labs/argus/commit/0a63190347c0d03dfc0d3235f14d1f0ac7acdc98)), closes [#536](https://github.com/huntridge-labs/argus/issues/536)

### Dependencies

* **deps:** refresh pnpm lockfile for fast-uri 3.1.9 ([#539](https://github.com/huntridge-labs/argus/issues/539)) ([882b4d8](https://github.com/huntridge-labs/argus/commit/882b4d8622f1efdf3c3d2081733a4309a8f2b608)), closes [#538](https://github.com/huntridge-labs/argus/issues/538), references [128-#131](https://github.com/128-/issues/131)
* **deps:** Refresh Python lockfile (uv.lock) ([#504](https://github.com/huntridge-labs/argus/issues/504)) ([83f2428](https://github.com/huntridge-labs/argus/commit/83f242854a38791409700fc89c5ea1e01b7f8f95))
* **deps:** Update github-actions-minor-patch ([#466](https://github.com/huntridge-labs/argus/issues/466)) ([f15020d](https://github.com/huntridge-labs/argus/commit/f15020dcd21df994783dc3ee3785d9acacfc0a53))
* **deps:** Update python-deps ([#535](https://github.com/huntridge-labs/argus/issues/535)) ([585d5e4](https://github.com/huntridge-labs/argus/commit/585d5e40c1b2770edba64d93eaa2ce81bc17bede))
* **deps:** Update tool-versions ([#541](https://github.com/huntridge-labs/argus/issues/541)) ([61b3310](https://github.com/huntridge-labs/argus/commit/61b3310d9f0181a00bc77eb156aedc401721deef)), references [#540](https://github.com/huntridge-labs/argus/issues/540)


### Continuous Integration

* **python:** test on Python 3.15 and stop Renovate bumping the runtime ([#545](https://github.com/huntridge-labs/argus/issues/545)) ([3c6f251](https://github.com/huntridge-labs/argus/commit/3c6f2510f168d28ec53bbd1d228ee4c71939f908)), closes [#544](https://github.com/huntridge-labs/argus/issues/544)
* **release:** ship image SBOMs as one attested archive ([#515](https://github.com/huntridge-labs/argus/issues/515)) ([9316414](https://github.com/huntridge-labs/argus/commit/9316414f1738a711cbb8f3dfe7afb0597cc6782c)), closes [#514](https://github.com/huntridge-labs/argus/issues/514), references [#514](https://github.com/huntridge-labs/argus/issues/514)
* **renovate:** clear minimumReleaseAge for lockFileMaintenance ([#547](https://github.com/huntridge-labs/argus/issues/547)) ([efca91c](https://github.com/huntridge-labs/argus/commit/efca91c5ed255699174935d316f5667f7d686d41)), closes [#546](https://github.com/huntridge-labs/argus/issues/546)

## [1.14.2](https://github.com/huntridge-labs/argus/compare/1.14.1...1.14.2) (2026-11-02)

### Bug Fixes

* **clamav:** re-pin clamav/clamav:1.5.4 after Cisco's bot re-pushed the tag ([daa1995](https://github.com/huntridge-labs/argus/commit/daa19954c83f95b7eca4e943157211a2990e2456)), references [#530](https://github.com/huntridge-labs/argus/issues/530)
* **deps:** bump undici, certifi, virtualenv and filelock past open advisories ([#527](https://github.com/huntridge-labs/argus/issues/527)) ([830c01d](https://github.com/huntridge-labs/argus/commit/830c01d4f170788532eee61dd306f0e0459cb29d)), closes [#526](https://github.com/huntridge-labs/argus/issues/526)
* **deps:** require a Node.js release patched for CVE-2026-111497 ([58e2e4d](https://github.com/huntridge-labs/argus/commit/58e2e4dd6ec613ac410ed43662cd70a18ea22d7b)), closes [#530](https://github.com/huntridge-labs/argus/issues/530)

### Dependencies

* **deps:** bump the docker-all group across 1 directory with 2 updates ([#534](https://github.com/huntridge-labs/argus/issues/534)) ([da093c1](https://github.com/huntridge-labs/argus/commit/da093c11c5aa814d45f397f20c4c3d018d284db9))
* **deps:** bump the npm-minor-patch group across 1 directory with 2 updates ([#533](https://github.com/huntridge-labs/argus/issues/533)) ([9b30184](https://github.com/huntridge-labs/argus/commit/9b3018438196a3503d1140061852d988de4abba7))
* **deps:** move anthropic SDK to v2; it sends the API key as Authorization: Bearer ([#522](https://github.com/huntridge-labs/argus/issues/522)) ([7bc1220](https://github.com/huntridge-labs/argus/commit/7bc122083b2aec925c7774b4bac385bd0c78758d)), references [#519](https://github.com/huntridge-labs/argus/issues/519)
* **deps:** Update dependency node to v26 ([#523](https://github.com/huntridge-labs/argus/issues/523)) ([f298a00](https://github.com/huntridge-labs/argus/commit/f298a0082a5852b657cbc19642461009168211c5))
* **deps:** Update dependency pip to v26.2.2 ([#520](https://github.com/huntridge-labs/argus/issues/520)) ([a3e6660](https://github.com/huntridge-labs/argus/commit/a3e666090ce1fa4fcb8a83446a0dd33feeb0271e))
* **deps:** Update python-deps ([#519](https://github.com/huntridge-labs/argus/issues/519)) ([d885695](https://github.com/huntridge-labs/argus/commit/d885695a5451554d66705373782fc397eaef66c7))
* **deps:** Update tool-versions ([#521](https://github.com/huntridge-labs/argus/issues/521)) ([d6bbb77](https://github.com/huntridge-labs/argus/commit/d6bbb778d61ae39a7df6e5dd65174b32c1f04141)), references [#518](https://github.com/huntridge-labs/argus/issues/518)


### Documentation

* **pyproject:** update ai extra comment for anthropic v2 ([#525](https://github.com/huntridge-labs/argus/issues/525)) ([c66fbf0](https://github.com/huntridge-labs/argus/commit/c66fbf08241600d5f2e1f63c0a308de95d7709d9)), closes [#524](https://github.com/huntridge-labs/argus/issues/524)

## [1.14.1](https://github.com/huntridge-labs/argus/compare/1.14.0...1.14.1) (2026-10-26)

### Continuous Integration

* **release:** attach SBOMs while the release is still a draft ([#513](https://github.com/huntridge-labs/argus/issues/513)) ([71f438b](https://github.com/huntridge-labs/argus/commit/71f438b0bb0d0be312add6974a524181f547d030))

## [1.14.0](https://github.com/huntridge-labs/argus/compare/1.13.0...1.14.0) (2026-10-26)

### Features

* **cli:** add argus sbom inspect to show what an SBOM describes ([#498](https://github.com/huntridge-labs/argus/issues/498)) ([da7df3d](https://github.com/huntridge-labs/argus/commit/da7df3de038bb7b84830148de7e6fd4e8ca74aac)), closes [#492](https://github.com/huntridge-labs/argus/issues/492) [#493](https://github.com/huntridge-labs/argus/issues/493) [#494](https://github.com/huntridge-labs/argus/issues/494)
* **osv:** record when each advisory was last modified ([26c8c10](https://github.com/huntridge-labs/argus/commit/26c8c10aebfd79b71279ef01620adbb18cd213b0)), references [#508](https://github.com/huntridge-labs/argus/issues/508)
* **sbom:** pick trivy or grype from the SBOM's generator ([#497](https://github.com/huntridge-labs/argus/issues/497)) ([344b539](https://github.com/huntridge-labs/argus/commit/344b53941b1d4b81e98cd8fb0d077bd27d1a0810)), closes [#492](https://github.com/huntridge-labs/argus/issues/492) [#493](https://github.com/huntridge-labs/argus/issues/493)
* **scanners:** add triage fields to trivy and grype findings ([#499](https://github.com/huntridge-labs/argus/issues/499)) ([f78b652](https://github.com/huntridge-labs/argus/commit/f78b6529b2a66abcc327346ae5081bafcaf6e52b)), closes [#495](https://github.com/huntridge-labs/argus/issues/495)

### Bug Fixes

* **containers:** re-pin clamav after Oct 26 upstream rebuild ([#506](https://github.com/huntridge-labs/argus/issues/506)) ([dd38eca](https://github.com/huntridge-labs/argus/commit/dd38ecac7e1acfd381ee43e1147a0e1ca287988b)), closes [#505](https://github.com/huntridge-labs/argus/issues/505)
* **containers:** re-pin zap after Oct 26 upstream rebuild ([#511](https://github.com/huntridge-labs/argus/issues/511)) ([2fc7bcf](https://github.com/huntridge-labs/argus/commit/2fc7bcf575c6656db202a1cce12832a3bde76753)), closes [#510](https://github.com/huntridge-labs/argus/issues/510)
* **osv:** report one finding per alias group, not one per database record ([#503](https://github.com/huntridge-labs/argus/issues/503)) ([c5723ee](https://github.com/huntridge-labs/argus/commit/c5723eeb6a56051a01b6a73dbc6036ec1979b03f)), references [#502](https://github.com/huntridge-labs/argus/issues/502)
* **sbom:** mark a scan incomplete when the matcher skipped the OS packages ([#496](https://github.com/huntridge-labs/argus/issues/496)) ([0315c19](https://github.com/huntridge-labs/argus/commit/0315c194f9b37442b5c506ef041a317b7772dcc7)), closes [#492](https://github.com/huntridge-labs/argus/issues/492)

### Dependencies

* **deps:** bump the npm-minor-patch group with 2 updates ([#507](https://github.com/huntridge-labs/argus/issues/507)) ([8f226f7](https://github.com/huntridge-labs/argus/commit/8f226f7a780a6367b1402af2f9b3d1193e859e69))
* **deps:** Update python-deps ([#487](https://github.com/huntridge-labs/argus/issues/487)) ([ad71d1d](https://github.com/huntridge-labs/argus/commit/ad71d1db73d8619278b8c38dbb9b725d790d3b34))
* **deps:** Update tool-versions ([#488](https://github.com/huntridge-labs/argus/issues/488)) ([ed2dbc4](https://github.com/huntridge-labs/argus/commit/ed2dbc46587ad0b01679f787485cbdb453a5e055))


### Continuous Integration

* **release:** keep :latest off prerelease images ([#501](https://github.com/huntridge-labs/argus/issues/501)) ([bd0c115](https://github.com/huntridge-labs/argus/commit/bd0c115af6e3f74698c5721e9eeefa7b9ef5fae0)), closes [#500](https://github.com/huntridge-labs/argus/issues/500), references [#500](https://github.com/huntridge-labs/argus/issues/500)
* **release:** publish signed per-platform SBOMs for release images ([#490](https://github.com/huntridge-labs/argus/issues/490)) ([8096f1d](https://github.com/huntridge-labs/argus/commit/8096f1dcc29d877d269fd7da410614c79dae3ec0)), closes [#489](https://github.com/huntridge-labs/argus/issues/489), references [#489](https://github.com/huntridge-labs/argus/issues/489) [#489](https://github.com/huntridge-labs/argus/issues/489) [#489](https://github.com/huntridge-labs/argus/issues/489)

## [1.13.0](https://github.com/huntridge-labs/argus/compare/1.12.8...1.13.0) (2026-10-22)

### Features

* **ci:** add issue-keyed ADR check, read-time index and scaffold ([81424cd](https://github.com/huntridge-labs/argus/commit/81424cd571781eeb163235943848a0ef06446485)), references [#483](https://github.com/huntridge-labs/argus/issues/483)
* **docsite:** read issue-keyed ADRs alongside decisions.yaml ([8da1a98](https://github.com/huntridge-labs/argus/commit/8da1a9877d20f6050806e28707c7d465045921c3)), references [#483](https://github.com/huntridge-labs/argus/issues/483)

### Bug Fixes

* **containers:** re-pin moved zap/clamav digests, read manifests by digest ([#476](https://github.com/huntridge-labs/argus/issues/476)) ([f5feba2](https://github.com/huntridge-labs/argus/commit/f5feba21e0ddeba5fa27f39adfd9a961cef225b0))
* **opengrep:** declare the scanner container entrypoint ([#454](https://github.com/huntridge-labs/argus/issues/454)) ([314a447](https://github.com/huntridge-labs/argus/commit/314a447bb35eaa4b34b8ebe817e61e1320128ac7))
* **scn:** validate explicit classify configurations ([#455](https://github.com/huntridge-labs/argus/issues/455)) ([cbfc56b](https://github.com/huntridge-labs/argus/commit/cbfc56b0745a4f7d535c57cbdb87a073c2dd8c6b))
* **vex:** match trivy/grype stdlib PURLs and fail CI when VEX misses ([#477](https://github.com/huntridge-labs/argus/issues/477)) ([87fc129](https://github.com/huntridge-labs/argus/commit/87fc129a9b2129070467e8665b25e37588d5210a))
* **vex:** scope CLI gitleaks suppressions with path-scoped trivy/grype ignore files ([#481](https://github.com/huntridge-labs/argus/issues/481)) ([ce936eb](https://github.com/huntridge-labs/argus/commit/ce936eb6014b89c646e8ac20c89d32ef971bc3d4)), references [#482](https://github.com/huntridge-labs/argus/issues/482)

### Security Tools

* **deps:** Update dependency opengrep to v1.30.2 ([#470](https://github.com/huntridge-labs/argus/issues/470)) ([e5f58ff](https://github.com/huntridge-labs/argus/commit/e5f58ff235774e30f6cd1e10b70aea07bc7ef320))

### Dependencies

* **deps:** bump @octokit/plugin-paginate-rest ([#464](https://github.com/huntridge-labs/argus/issues/464)) ([44ed9b7](https://github.com/huntridge-labs/argus/commit/44ed9b761667895b18214130cdfc5bbf18ad8808))
* **deps:** bump dateformat ([#474](https://github.com/huntridge-labs/argus/issues/474)) ([7c98254](https://github.com/huntridge-labs/argus/commit/7c982540ec9b2dc52a197b111f03fa9b7fab026a))
* **deps:** bump python ([#467](https://github.com/huntridge-labs/argus/issues/467)) ([3da8745](https://github.com/huntridge-labs/argus/commit/3da8745fab62d629228d02efba66084985653037))
* **deps:** bump the npm-minor-patch group across 1 directory with 2 updates ([#468](https://github.com/huntridge-labs/argus/issues/468)) ([eb15684](https://github.com/huntridge-labs/argus/commit/eb15684368ff89fdf0dbf5d83c06c8d7c79ce981))
* **deps:** lock Python deps with uv and hand them to Renovate ([#482](https://github.com/huntridge-labs/argus/issues/482)) ([eb570ba](https://github.com/huntridge-labs/argus/commit/eb570ba367e22f970052cad91d6d08e6132da6de))
* **deps:** update container images and tool versions ([#462](https://github.com/huntridge-labs/argus/issues/462)) ([8ecfdb1](https://github.com/huntridge-labs/argus/commit/8ecfdb14352058ce89fb623be330981404c6b419))
* **deps:** update python-slugify requirement ([#475](https://github.com/huntridge-labs/argus/issues/475)) ([ae3c25a](https://github.com/huntridge-labs/argus/commit/ae3c25aec5a9f04be47aafc0c02e8e253304fd1c))
* **deps:** Update tool-versions ([#479](https://github.com/huntridge-labs/argus/issues/479)) ([a0a9588](https://github.com/huntridge-labs/argus/commit/a0a9588d343c4f1d2495549444f266ba763aaef1)), references [#478](https://github.com/huntridge-labs/argus/issues/478)

### Maintenance

* **bandit:** skip subprocess audit rules B404, B603, B607 ([9dd6637](https://github.com/huntridge-labs/argus/commit/9dd66373d87b7de540c0722cc8b17eba5dafcc9b)), closes [#485](https://github.com/huntridge-labs/argus/issues/485)


### Documentation

* **adr:** record issue-keyed ADRs as ADR-483 ([7540c07](https://github.com/huntridge-labs/argus/commit/7540c07de38a1002b9fcc7544b5bd6fbb7e4eee1)), references [#483](https://github.com/huntridge-labs/argus/issues/483)
* **adr:** record skipping Bandit's subprocess audit rules ([dbec159](https://github.com/huntridge-labs/argus/commit/dbec15997e7134dbad843e217ad2384b9a65a58b)), references [#485](https://github.com/huntridge-labs/argus/issues/485)
* **agents:** make AGENTS.md the single entry point for coding agents ([aae7704](https://github.com/huntridge-labs/argus/commit/aae7704a208d259776a5d129292f2e02ace8d26b)), references [#483](https://github.com/huntridge-labs/argus/issues/483)
* **ai:** close decisions.yaml to new entries and link the issue process ([02739eb](https://github.com/huntridge-labs/argus/commit/02739ebaf8cd80926b21ee57adfebfd62f1cbf04)), references [#483](https://github.com/huntridge-labs/argus/issues/483)
* **contributing:** link AGENTS.md by URL so the docsite build resolves it ([2359ada](https://github.com/huntridge-labs/argus/commit/2359ada82aa48f7d8b0d6b7b7c36b6eba2388167)), references [#483](https://github.com/huntridge-labs/argus/issues/483)

### Continuous Integration

* **pypi:** skip TestPyPI publish on fork PRs ([#469](https://github.com/huntridge-labs/argus/issues/469)) ([e781a3b](https://github.com/huntridge-labs/argus/commit/e781a3b7f949af11a6f325305b75b59c170cab9f))
* **test-actions:** skip E2E coverage PR comment on fork PRs ([#473](https://github.com/huntridge-labs/argus/issues/473)) ([0f2dec9](https://github.com/huntridge-labs/argus/commit/0f2dec98eed653671a045ebe40636a209eadbef9))

## [1.12.8](https://github.com/huntridge-labs/argus/compare/1.12.7...1.12.8) (2026-10-05)

### Bug Fixes

* **cli:** apply per-scanner path and keep locations repo-relative ([#459](https://github.com/huntridge-labs/argus/issues/459)) ([d3c20f4](https://github.com/huntridge-labs/argus/commit/d3c20f469dca37e6df99e239816652e0574f72ca)), closes [#458](https://github.com/huntridge-labs/argus/issues/458)
* **deps:** remove all pnpm overrides; don't force versions tools don't declare ([#452](https://github.com/huntridge-labs/argus/issues/452)) ([bb568f6](https://github.com/huntridge-labs/argus/commit/bb568f66f14b66ace428828db0c7f86b61b9bf10))
* **scanners:** pass native config and ignore files to the tool ([#457](https://github.com/huntridge-labs/argus/issues/457)) ([7d01d61](https://github.com/huntridge-labs/argus/commit/7d01d61deabd646b5d6e73a3d16eca6f9a0330f0))

### Dependencies

* **deps:** bump node ([#460](https://github.com/huntridge-labs/argus/issues/460)) ([5deab88](https://github.com/huntridge-labs/argus/commit/5deab88cd98d85a41ed6259508629fa68fe10e9a))
* **deps:** bump the pip-all group with 2 updates ([#461](https://github.com/huntridge-labs/argus/issues/461)) ([6eda535](https://github.com/huntridge-labs/argus/commit/6eda535b54513cdb86b54a17a75e34660cfdfbc0))


## [1.12.7](https://github.com/huntridge-labs/argus/compare/1.12.6...1.12.7) (2026-10-01)

### Bug Fixes

* **core:** apply each tool's ignore file to that tool only ([#447](https://github.com/huntridge-labs/argus/issues/447)) ([9105252](https://github.com/huntridge-labs/argus/commit/91052528bbed7662b54e239245d84f3706bb0123))
* **deps:** raise fast-uri and js-yaml override floors ([#442](https://github.com/huntridge-labs/argus/issues/442)) ([01ac364](https://github.com/huntridge-labs/argus/commit/01ac3642f7a4554e23619962de62a33b39643322))
* **deps:** raise fast-uri, ip-address and undici override floors ([#445](https://github.com/huntridge-labs/argus/issues/445)) ([bb6aced](https://github.com/huntridge-labs/argus/commit/bb6aced744866fe254c0d356c554b03e88800fc9))
* **examples:** pin third-party actions; annotate Argus self-references ([#444](https://github.com/huntridge-labs/argus/issues/444)) ([9f57eda](https://github.com/huntridge-labs/argus/commit/9f57eda658e27447f6242439723495a5c111738c))
* **security:** only open https URLs in enrichment and tool-currency fetches ([#443](https://github.com/huntridge-labs/argus/issues/443)) ([2d6d0f2](https://github.com/huntridge-labs/argus/commit/2d6d0f2ff25b445458b91cec241041357160081f))

### Security Tools

* **deps:** update grype, syft, checkov and terraform pins ([#450](https://github.com/huntridge-labs/argus/issues/450)) ([3f52427](https://github.com/huntridge-labs/argus/commit/3f5242718f61dc6a678bd4309a69205cfc398021)), references [#449](https://github.com/huntridge-labs/argus/issues/449) [#448](https://github.com/huntridge-labs/argus/issues/448)

### Dependencies

* **deps:** bump the docker-all group across 1 directory with 2 updates ([#451](https://github.com/huntridge-labs/argus/issues/451)) ([1779318](https://github.com/huntridge-labs/argus/commit/1779318615646e1793459db394bb022002ad541d))
* **deps:** bump the npm-minor-patch group across 1 directory with 3 updates ([#438](https://github.com/huntridge-labs/argus/issues/438)) ([0c231fa](https://github.com/huntridge-labs/argus/commit/0c231faeb8df371b5f0913b1725653e5973f3678))
* **deps:** Update github-actions-minor-patch ([#435](https://github.com/huntridge-labs/argus/issues/435)) ([98456e0](https://github.com/huntridge-labs/argus/commit/98456e043b180c31ec7691bdb17d900c3f596ebd))
* **deps:** update python-slugify requirement ([#440](https://github.com/huntridge-labs/argus/issues/440)) ([a50e85b](https://github.com/huntridge-labs/argus/commit/a50e85ba5bd6cc5b513705a955836e2cd7e11c88))


### Continuous Integration

* **pre-commit:** enforce hooks in CI; local hook checks staged files only ([#441](https://github.com/huntridge-labs/argus/issues/441)) ([514fd0b](https://github.com/huntridge-labs/argus/commit/514fd0bbbef68bd059602571d8519086b9589cbb))

## [1.12.6](https://github.com/huntridge-labs/argus/compare/1.12.5...1.12.6) (2026-09-22)

### Bug Fixes

* **container:** a scan that did not run is never a pass ([#427](https://github.com/huntridge-labs/argus/issues/427)) ([99c0166](https://github.com/huntridge-labs/argus/commit/99c01660954aa2106165edad7b6724eb437aa460))
* **containers:** re-pin clamav 1.5.4 digest after weekly re-push ([#434](https://github.com/huntridge-labs/argus/issues/434)) ([9ba6f13](https://github.com/huntridge-labs/argus/commit/9ba6f13fbd03ea7e8b2d891abadae5b694d5737c)), references [#426](https://github.com/huntridge-labs/argus/issues/426)

### Security Tools

* **deps:** Update dependency zizmor to v1.30.1 ([#431](https://github.com/huntridge-labs/argus/issues/431)) ([32e1f51](https://github.com/huntridge-labs/argus/commit/32e1f51f3330ebd418a4d0c62f8d06d6870b1910))

### Dependencies

* **deps:** bump the npm-minor-patch group across 1 directory with 2 updates ([#432](https://github.com/huntridge-labs/argus/issues/432)) ([0d2b932](https://github.com/huntridge-labs/argus/commit/0d2b932c4a3e70448ce70bd9d16da441c368a300))
* **deps:** bump the pip-all group across 1 directory with 2 updates ([#433](https://github.com/huntridge-labs/argus/issues/433)) ([11c55cf](https://github.com/huntridge-labs/argus/commit/11c55cfb25cc6490da52220fa7aabb9f9f905dc5))
* **deps:** Update container-images ([#430](https://github.com/huntridge-labs/argus/issues/430)) ([aed9782](https://github.com/huntridge-labs/argus/commit/aed97826ab1f12f8aecd3191420cfb641bfd8265))


## [1.12.5](https://github.com/huntridge-labs/argus/compare/1.12.4...1.12.5) (2026-09-15)

### Bug Fixes

* **containers:** re-pin clamav 1.5.4 digest after upstream re-push ([#426](https://github.com/huntridge-labs/argus/issues/426)) ([552b9fa](https://github.com/huntridge-labs/argus/commit/552b9fa34435f4ab75749b8a56cbf61cb64a8afe))

### Security Tools

* **deps:** Update dependency opengrep to v1.30.0 ([#423](https://github.com/huntridge-labs/argus/issues/423)) ([d1fc70b](https://github.com/huntridge-labs/argus/commit/d1fc70be1a54ff0c6f0b71e96fcb8f23e98018e6))

### Dependencies

* **deps:** bump cz-emoji-conventional ([#424](https://github.com/huntridge-labs/argus/issues/424)) ([677caae](https://github.com/huntridge-labs/argus/commit/677caaee1d59a4b39b125f25a1d4a0ba620d9e62))
* **deps:** bump the docker-all group across 2 directories with 2 updates ([#425](https://github.com/huntridge-labs/argus/issues/425)) ([13d1e03](https://github.com/huntridge-labs/argus/commit/13d1e03612641cd1f98343124001f2d316a0008e))
* **deps:** Update github-actions-minor-patch ([#383](https://github.com/huntridge-labs/argus/issues/383)) ([2cfbc4d](https://github.com/huntridge-labs/argus/commit/2cfbc4d67772e5480a92900499655d155c37cb40))
* **deps:** Update hashicorp/terraform Docker tag to v1.16.1 ([#422](https://github.com/huntridge-labs/argus/issues/422)) ([3a470ad](https://github.com/huntridge-labs/argus/commit/3a470ad83660bf46845ea8ae1e55b1ddf830f19c))


## [1.12.4](https://github.com/huntridge-labs/argus/compare/1.12.3...1.12.4) (2026-09-08)

### Bug Fixes

* **containers:** re-pin clamav digest after upstream tag re-push ([#420](https://github.com/huntridge-labs/argus/issues/420)) ([ee83fe8](https://github.com/huntridge-labs/argus/commit/ee83fe899640d77e73b218cf660ed19792bd668f))

### Dependencies

* **deps:** bump conventional-changelog-conventionalcommits ([#414](https://github.com/huntridge-labs/argus/issues/414)) ([b8da3af](https://github.com/huntridge-labs/argus/commit/b8da3af14a182e36400f80517368131d0021f4e4))
* **deps:** bump node ([#415](https://github.com/huntridge-labs/argus/issues/415)) ([ca3f188](https://github.com/huntridge-labs/argus/commit/ca3f188f92a9739dcefbb9bdfabd8cd251c37f72))
* **deps:** update coverage requirement in the pip-all group ([#419](https://github.com/huntridge-labs/argus/issues/419)) ([8ae0f54](https://github.com/huntridge-labs/argus/commit/8ae0f5464c853df2b58b46742b2cada4b391c461))
* **deps:** update tool versions and container image pins together ([#421](https://github.com/huntridge-labs/argus/issues/421)) ([8955c51](https://github.com/huntridge-labs/argus/commit/8955c511ecdafe8094f9b7ce18ed199cecb98db6))


## [1.12.3](https://github.com/huntridge-labs/argus/compare/1.12.2...1.12.3) (2026-08-26)

### Bug Fixes

* **ci:** only report a pin stale when upstream is actually newer ([#413](https://github.com/huntridge-labs/argus/issues/413)) ([c7309cf](https://github.com/huntridge-labs/argus/commit/c7309cf91fe10961ccb053d65471d4754e440ef0)), closes [#174-1](https://github.com/huntridge-labs/argus/issues/174-1)
* **containers:** refresh clamav 1.5.4 digest after upstream tag re-push ([#410](https://github.com/huntridge-labs/argus/issues/410)) ([4ba8286](https://github.com/huntridge-labs/argus/commit/4ba82867d515dd7249a83045edd2843d7a36ad23))
* **scanner-codeql:** stop summary crash on empty counts and fail the severity gate closed ([#409](https://github.com/huntridge-labs/argus/issues/409)) ([20d7f1e](https://github.com/huntridge-labs/argus/commit/20d7f1e81e7051b11c21de56020ec39e6bee7a85))

### Security Tools

* **deps:** bump osv-scanner to v2.5.1 ([#412](https://github.com/huntridge-labs/argus/issues/412)) ([0777fa9](https://github.com/huntridge-labs/argus/commit/0777fa96de52c46881036a6c643a29ffe5bfa773)), references [#382](https://github.com/huntridge-labs/argus/issues/382) [#95](https://github.com/huntridge-labs/argus/issues/95) [#95](https://github.com/huntridge-labs/argus/issues/95) [#382](https://github.com/huntridge-labs/argus/issues/382)
* **deps:** update trivy 0.74.0, opengrep 1.27.1, checkov 3.3.11 as one consistent set ([#411](https://github.com/huntridge-labs/argus/issues/411)) ([d3f6fca](https://github.com/huntridge-labs/argus/commit/d3f6fca90cd052dcd2654e50652111a933bc5555)), references [#406](https://github.com/huntridge-labs/argus/issues/406) [#406](https://github.com/huntridge-labs/argus/issues/406)

### Dependencies

* **deps:** bump the npm-minor-patch group with 3 updates ([#408](https://github.com/huntridge-labs/argus/issues/408)) ([101e657](https://github.com/huntridge-labs/argus/commit/101e657e14a04c98f2fc924fd3d5763072750c46))


## [1.12.2](https://github.com/huntridge-labs/argus/compare/1.12.1...1.12.2) (2026-08-18)

### Bug Fixes

* **ci:** retry transient GitHub failures in the tool-currency check ([#401](https://github.com/huntridge-labs/argus/issues/401)) ([ed8e469](https://github.com/huntridge-labs/argus/commit/ed8e4697c8e7a8de4a163c7dfdc14416092ba0a6)), references [#382](https://github.com/huntridge-labs/argus/issues/382) [#382](https://github.com/huntridge-labs/argus/issues/382)
* **deps:** drop the stale python-multipart floor from the browser extra ([#399](https://github.com/huntridge-labs/argus/issues/399)) ([f0270b5](https://github.com/huntridge-labs/argus/commit/f0270b58c2831851e6d66e051d6c57e75deb800d)), references [#395](https://github.com/huntridge-labs/argus/issues/395) [394-#398](https://github.com/394-/issues/398)
* **deps:** raise the requests floor to >=2.33.0 ([#400](https://github.com/huntridge-labs/argus/issues/400)) ([33e6c7a](https://github.com/huntridge-labs/argus/commit/33e6c7ae8731ab576ae21aeb374c2c7b8c0c3fb7)), closes [#396](https://github.com/huntridge-labs/argus/issues/396)

### Security Tools

* **deps:** bump the promptfoo image to 0.122.0 ([#402](https://github.com/huntridge-labs/argus/issues/402)) ([57c7b60](https://github.com/huntridge-labs/argus/commit/57c7b60b8b4b76413b4813c14ad3901e2583fb8a)), references [#382](https://github.com/huntridge-labs/argus/issues/382)

### Dependencies

* **deps:** bump @octokit/plugin-paginate-rest in the npm-major group ([#392](https://github.com/huntridge-labs/argus/issues/392)) ([17d9271](https://github.com/huntridge-labs/argus/commit/17d9271b94a579e1e8e850de260a00c1dffe3276))
* **deps:** bump release-it in the npm-minor-patch group ([#404](https://github.com/huntridge-labs/argus/issues/404)) ([85933b0](https://github.com/huntridge-labs/argus/commit/85933b05d0e32481d8bad7a78d420894479b7d69))
* **deps:** bump the docker-all group across 2 directories with 2 updates ([#405](https://github.com/huntridge-labs/argus/issues/405)) ([714bf1f](https://github.com/huntridge-labs/argus/commit/714bf1fb1b3959946400f0ed4a964771dc35c132))
* **deps:** Update container-images ([#403](https://github.com/huntridge-labs/argus/issues/403)) ([f702249](https://github.com/huntridge-labs/argus/commit/f7022496daf2bc8832f257aaebeed2687da8901d))
* **deps:** Update tool-versions ([#391](https://github.com/huntridge-labs/argus/issues/391)) ([d698b65](https://github.com/huntridge-labs/argus/commit/d698b65ba89e914855732eb13b7e4f55595133dd)), references [#390](https://github.com/huntridge-labs/argus/issues/390)


## [1.12.1](https://github.com/huntridge-labs/argus/compare/1.12.0...1.12.1) (2026-08-09)

### Bug Fixes

* **bandit:** honor skip_check and check from argus.yml ([#386](https://github.com/huntridge-labs/argus/issues/386)) ([cab3efb](https://github.com/huntridge-labs/argus/commit/cab3efbc4a6a98bf42138752d2975cfa0e05bb0d)), closes [#385](https://github.com/huntridge-labs/argus/issues/385)
* **opengrep:** switch scanner image to alpine via the musllinux binary ([#389](https://github.com/huntridge-labs/argus/issues/389)) ([ed9a67d](https://github.com/huntridge-labs/argus/commit/ed9a67d8e93199081659a071480486fb6404310f))
* **zap:** refresh 2.17.0 image digest after upstream tag re-push ([#387](https://github.com/huntridge-labs/argus/issues/387)) ([6aaf888](https://github.com/huntridge-labs/argus/commit/6aaf888f985849efbe74c1a1a79fb01c24d46a5b))

### Dependencies

* **deps:** floor four transitive npm deps past high-severity advisories ([#388](https://github.com/huntridge-labs/argus/issues/388)) ([ada4feb](https://github.com/huntridge-labs/argus/commit/ada4febf88c86f49e4bed215146d10a10b851d64))
* **deps:** Update container-images ([#384](https://github.com/huntridge-labs/argus/issues/384)) ([9c6f4a2](https://github.com/huntridge-labs/argus/commit/9c6f4a2642f046c32f9517a222d4b13afcd93f71))


## [1.12.0](https://github.com/huntridge-labs/argus/compare/1.11.0...1.12.0) (2026-08-04)

### Features

* **ci:** add a backstop for stale and inconsistent scanner pins ([a69aeb6](https://github.com/huntridge-labs/argus/commit/a69aeb652f39eca1ceefd893faa67eb4606d876e)), references [#375](https://github.com/huntridge-labs/argus/issues/375)

### Bug Fixes

* **ci:** stop the manifest check confusing rate limits with bad pins ([ce9e8df](https://github.com/huntridge-labs/argus/commit/ce9e8df25427c5255892c3111f1e6b9e6ca29fcb))
* **ci:** unbreak the release, unit-test, and GHCR cleanup pipelines ([#378](https://github.com/huntridge-labs/argus/issues/378)) ([a58e9ab](https://github.com/huntridge-labs/argus/commit/a58e9aba9d7bc8b1957d5c60b36759ebc460bd68))

### Dependencies

* **deps:** bump @j-ulrich/release-it-regex-bumper ([#377](https://github.com/huntridge-labs/argus/issues/377)) ([91abc26](https://github.com/huntridge-labs/argus/commit/91abc26e69d99e2a9bc68f61d2e168c1c41afde9))
* **deps:** Update github-actions-minor-patch ([#360](https://github.com/huntridge-labs/argus/issues/360)) ([810caaf](https://github.com/huntridge-labs/argus/commit/810caaf5c334ce31451e01ad10693783367267dd))
* **deps:** update the four scanners past the 7-day age gate ([#380](https://github.com/huntridge-labs/argus/issues/380)) ([88e4823](https://github.com/huntridge-labs/argus/commit/88e4823a4d96d1109dac2ba5aa813302a88e25ac))
* **deps:** Update tool-versions ([#375](https://github.com/huntridge-labs/argus/issues/375)) ([9f03be1](https://github.com/huntridge-labs/argus/commit/9f03be10cbbe4ead60ea7c248a3c2440a3a94284))
* **deps:** upgrade the release toolchain to release-it 21 (supersedes [#376](https://github.com/huntridge-labs/argus/issues/376)) ([#379](https://github.com/huntridge-labs/argus/issues/379)) ([fc18dc4](https://github.com/huntridge-labs/argus/commit/fc18dc44c756148b4a26fa2fe4a20ea4b480cd59))

### Maintenance

* **renovate:** run daily and track tree-sitter explicitly ([965cb01](https://github.com/huntridge-labs/argus/commit/965cb018d6a9fc60eca5b4ff73dd47ea70d62e10))


### Documentation

* **roadmap:** add Apex / Visualforce SAST initiative ([8476de8](https://github.com/huntridge-labs/argus/commit/8476de81a44f6360c41fcd8d98b31a8cdfd268b7))

## [1.11.0](https://github.com/huntridge-labs/argus/compare/1.10.0...1.11.0) (2026-07-28)

### Features

* **mcp:** migrate the MCP server to the mcp 2.x SDK ([4cfebc9](https://github.com/huntridge-labs/argus/commit/4cfebc9301cce7c81cac359caee5d3fa127ff616)), closes [#168-O](https://github.com/huntridge-labs/argus/issues/168-O)

### Bug Fixes

* **deps:** cap mcp below 2.0 to unbreak the test suite ([e779206](https://github.com/huntridge-labs/argus/commit/e779206dbaa36c858f94b19c6115cd256622f037))

### Security Tools

* **deps:** update grype to v0.116.0 and syft to v1.48.0 container images ([40adf85](https://github.com/huntridge-labs/argus/commit/40adf850807ef5e6c8c79a7d4965669eb07ddd5c))
* **deps:** update grype, syft, and zizmor in CLI and supply-chain images ([97836dd](https://github.com/huntridge-labs/argus/commit/97836ddb7125a01e0a96baa70bd6ef6dc98aa939))

### Dependencies

* **deps:** bump python ([#371](https://github.com/huntridge-labs/argus/issues/371)) ([241424d](https://github.com/huntridge-labs/argus/commit/241424d009e0468355cdf163dd61d96e8ba3e927))
* **deps:** update actions/setup-node and actions/setup-python to v7 ([0d88eb8](https://github.com/huntridge-labs/argus/commit/0d88eb814da782abdf19690a370cbc2e386747d0))


## [1.10.0](https://github.com/huntridge-labs/argus/compare/1.9.2...1.10.0) (2026-07-21)

### Features

* **container:** apply OpenVEX documents to trivy and grype scans ([#364](https://github.com/huntridge-labs/argus/issues/364)) ([a8b6750](https://github.com/huntridge-labs/argus/commit/a8b6750440a938677602b3c8ea1a177ddec4da01))
* **vex:** apply OpenVEX to the CLI container's bundled-Go criticals ([#367](https://github.com/huntridge-labs/argus/issues/367)) ([41c8a19](https://github.com/huntridge-labs/argus/commit/41c8a192726a0aced5cf13a95c4ec0afa1a52267))

### Bug Fixes

* **build-containers:** surface Grype findings in the container PR comment ([#362](https://github.com/huntridge-labs/argus/issues/362)) ([fa10590](https://github.com/huntridge-labs/argus/commit/fa105900b4003208deaba19378dfa64bbb85cf81))

### Dependencies

* **deps:** Update container-images ([#361](https://github.com/huntridge-labs/argus/issues/361)) ([e2a89b2](https://github.com/huntridge-labs/argus/commit/e2a89b217749552badd922e518711381cc33b7a3))


### Code Refactoring

* **vex:** hoist OpenVEX into a shared capability; enable grype + trivy ([#365](https://github.com/huntridge-labs/argus/issues/365)) ([b38ea7b](https://github.com/huntridge-labs/argus/commit/b38ea7b20e24abf565827c1b105f6b6282f1c515)), closes [#364](https://github.com/huntridge-labs/argus/issues/364)

## [1.9.2](https://github.com/huntridge-labs/argus/compare/1.9.1...1.9.2) (2026-07-19)

### Bug Fixes

* **examples:** harden example workflows against shell injection and add non-root USER ([#356](https://github.com/huntridge-labs/argus/issues/356)) ([e78d677](https://github.com/huntridge-labs/argus/commit/e78d677d442e685c47f89fbac3412f6a3c38393a)), closes [#355](https://github.com/huntridge-labs/argus/issues/355)

### Dependencies

* **deps:** bump @commitlint/cli in the npm-minor-patch group ([#359](https://github.com/huntridge-labs/argus/issues/359)) ([71b0197](https://github.com/huntridge-labs/argus/commit/71b019752687aed35acca56ce6a43ad91a6268e8))
* **deps:** bump node ([#358](https://github.com/huntridge-labs/argus/issues/358)) ([494cebc](https://github.com/huntridge-labs/argus/commit/494cebc0f4508b5610ef8d34f6902aa096ed8812))


### Documentation

* **ai:** add ADR-035 — Argus informs, never decides ([e0cedad](https://github.com/huntridge-labs/argus/commit/e0cedadf8b81da52f2d424c2f2c9c9b62c1c721a)), closes [#250](https://github.com/huntridge-labs/argus/issues/250)

## [1.9.1](https://github.com/huntridge-labs/argus/compare/1.9.0...1.9.1) (2026-07-15)

### Bug Fixes

* **ci:** cap coverage below 7.15.1 to unblock Python 3.14 CI ([#350](https://github.com/huntridge-labs/argus/issues/350)) ([bd54f77](https://github.com/huntridge-labs/argus/commit/bd54f778e113c945d9c231b2e6a4bc23b192227e))

### Security Tools

* **deps:** Update github/codeql-action digest to 99df26d ([#348](https://github.com/huntridge-labs/argus/issues/348)) ([40196e9](https://github.com/huntridge-labs/argus/commit/40196e9fd78d20fdc6391fd4aecc0d71ae34710b))

### Dependencies

* **deps:** bump the npm-minor-patch group with 2 updates ([#345](https://github.com/huntridge-labs/argus/issues/345)) ([0fc9e9c](https://github.com/huntridge-labs/argus/commit/0fc9e9c121b6572fe0fc221801428cbabe18dc73))
* **deps:** Update container-images ([#349](https://github.com/huntridge-labs/argus/issues/349)) ([a272e45](https://github.com/huntridge-labs/argus/commit/a272e45945604e86e02681b48f5c4ebc3caf2004))
* **deps:** update coverage requirement in the pip-all group ([#353](https://github.com/huntridge-labs/argus/issues/353)) ([745ce81](https://github.com/huntridge-labs/argus/commit/745ce8122438034732cc2a8e58992b5497ebb8b7))
* **deps:** Update github-actions-major to v7 ([#352](https://github.com/huntridge-labs/argus/issues/352)) ([b018449](https://github.com/huntridge-labs/argus/commit/b018449e8101f7a89aee5377d10cdc5dd57946f3))
* **deps:** Update tool-versions ([#351](https://github.com/huntridge-labs/argus/issues/351)) ([713bc73](https://github.com/huntridge-labs/argus/commit/713bc735222c24fede84ebb45cff32ad9f958407))
* **deps:** update tree-sitter requirement in the pip-all group ([#346](https://github.com/huntridge-labs/argus/issues/346)) ([cfddd0d](https://github.com/huntridge-labs/argus/commit/cfddd0d2e5ad862821d5ca46fbb2bf1d0115d818))


### Documentation

* **mumps:** sync tree-sitter tested-range comments with <0.27 ceiling ([#347](https://github.com/huntridge-labs/argus/issues/347)) ([322191b](https://github.com/huntridge-labs/argus/commit/322191b4f29f7029e3b41592497cb2f5915f6744)), closes [#346](https://github.com/huntridge-labs/argus/issues/346)

## [1.9.0](https://github.com/huntridge-labs/argus/compare/1.8.1...1.9.0) (2026-07-12)

### Features

* **osv:** emit upstream fixed_version in finding metadata ([43b1c07](https://github.com/huntridge-labs/argus/commit/43b1c07a45361c1551b82dd61f12a6e10c63d97b))

### Bug Fixes

* **ci:** apply CodeQL disable before emitting run_codeql output ([#340](https://github.com/huntridge-labs/argus/issues/340)) ([6e07e76](https://github.com/huntridge-labs/argus/commit/6e07e767aa89adee68429c8d01681f6a355cf0d5)), closes [#330](https://github.com/huntridge-labs/argus/issues/330)
* **ci:** bring scanner-zap PR comment + summary to parity ([#341](https://github.com/huntridge-labs/argus/issues/341)) ([2bc79c3](https://github.com/huntridge-labs/argus/commit/2bc79c3cb449321e5242c649e1375c920cb71cd3)), closes [#324](https://github.com/huntridge-labs/argus/issues/324) [#328](https://github.com/huntridge-labs/argus/issues/328) [#324](https://github.com/huntridge-labs/argus/issues/324) [#328](https://github.com/huntridge-labs/argus/issues/328) [#322](https://github.com/huntridge-labs/argus/issues/322) [#324](https://github.com/huntridge-labs/argus/issues/324) [#328](https://github.com/huntridge-labs/argus/issues/328)
* **ci:** emit scanner-summary artifacts + fix per-scanner PR comments ([#334](https://github.com/huntridge-labs/argus/issues/334)) ([4f9bd2d](https://github.com/huntridge-labs/argus/commit/4f9bd2d1cf589e879badf2ef5b6048c0e6fd1df3)), closes [#324](https://github.com/huntridge-labs/argus/issues/324) [#328](https://github.com/huntridge-labs/argus/issues/328) [#322](https://github.com/huntridge-labs/argus/issues/322) [#322](https://github.com/huntridge-labs/argus/issues/322) [#324](https://github.com/huntridge-labs/argus/issues/324)
* **ci:** gate container scan on failures + status-table the summary ([#336](https://github.com/huntridge-labs/argus/issues/336)) ([739ac35](https://github.com/huntridge-labs/argus/commit/739ac35efab7f968d4220d9e750751764f82758f)), closes [#333](https://github.com/huntridge-labs/argus/issues/333) [#333](https://github.com/huntridge-labs/argus/issues/333)
* **ci:** make grype/trivy-container PR-comment markers distinct ([#338](https://github.com/huntridge-labs/argus/issues/338)) ([3a71f22](https://github.com/huntridge-labs/argus/commit/3a71f224a72237fe9c8079e7fd365dc4a8aa2b1c))
* **ci:** repair linting summary status table + output contract ([#335](https://github.com/huntridge-labs/argus/issues/335)) ([caaf375](https://github.com/huntridge-labs/argus/commit/caaf3756f8d2a78699a1dd9aba8f4ab5a92ad756))
* **ci:** reusable-workflow lows — sbom default, container image gate, summary naming ([#343](https://github.com/huntridge-labs/argus/issues/343)) ([a96b645](https://github.com/huntridge-labs/argus/commit/a96b645fa81956bff2772c95d3e2b55da401202a)), closes [#332](https://github.com/huntridge-labs/argus/issues/332) [#332](https://github.com/huntridge-labs/argus/issues/332)
* **ci:** route infrastructure key to per-scanner workflows; deprecate wrappers ([#337](https://github.com/huntridge-labs/argus/issues/337)) ([abdf404](https://github.com/huntridge-labs/argus/commit/abdf40497a44d4b45d01cb2729c9383b3d25d897)), closes [#327](https://github.com/huntridge-labs/argus/issues/327) [333/#334](https://github.com/333/argus/issues/334)
* **ci:** separate linter tool errors from findings and surface them ([#342](https://github.com/huntridge-labs/argus/issues/342)) ([f41a4d4](https://github.com/huntridge-labs/argus/commit/f41a4d4b96a13408a4cc2edf589b70ef20dc7f8e)), closes [#325](https://github.com/huntridge-labs/argus/issues/325) [#325](https://github.com/huntridge-labs/argus/issues/325)
* **ci:** surface scanner failures — gate continue-on-error on allow_failure ([#333](https://github.com/huntridge-labs/argus/issues/333)) ([392469f](https://github.com/huntridge-labs/argus/commit/392469fdfd95fb02e44f826a335777bcac8f6654)), closes [#326](https://github.com/huntridge-labs/argus/issues/326) [#327](https://github.com/huntridge-labs/argus/issues/327)
* **docker:** harden release tool downloads with retries + temp-file extract ([359562c](https://github.com/huntridge-labs/argus/commit/359562c4638e407c72f31c52c6297dd511b265a9))
* **scn-detector:** emit scanner-summary-scn artifact for aggregator ([#339](https://github.com/huntridge-labs/argus/issues/339)) ([ab8b89b](https://github.com/huntridge-labs/argus/commit/ab8b89b2db56376a524524840386922d9d1d777e)), closes [#331](https://github.com/huntridge-labs/argus/issues/331)

## [1.8.1](https://github.com/huntridge-labs/argus/compare/1.8.0...1.8.1) (2026-07-06)

### Bug Fixes

* **deps:** remove invalid docker pre-release ignore from dependabot config ([e39cfe3](https://github.com/huntridge-labs/argus/commit/e39cfe32f127fe080b714514c204a0f81e0208cc)), closes [#318](https://github.com/huntridge-labs/argus/issues/318) [#15154](https://github.com/huntridge-labs/argus/issues/15154) [#318](https://github.com/huntridge-labs/argus/issues/318)
* **release:** pin conventionalcommits to v9 + guard changelog structure ([481e2be](https://github.com/huntridge-labs/argus/commit/481e2be97b70efc6836c25af435e219c69a16e64)), closes [#316](https://github.com/huntridge-labs/argus/issues/316) [#316](https://github.com/huntridge-labs/argus/issues/316)

### Dependencies

* **deps:** bump conventional-changelog-conventionalcommits ([#316](https://github.com/huntridge-labs/argus/issues/316)) ([1e1ea23](https://github.com/huntridge-labs/argus/commit/1e1ea2387bc3c036ee3398316e8901fe99e23ea6))
* **deps:** bump the npm-minor-patch group with 3 updates ([#317](https://github.com/huntridge-labs/argus/issues/317)) ([f8d481f](https://github.com/huntridge-labs/argus/commit/f8d481fbb1a892003f24d78b22cdde5ea512a2db))
* **deps:** Update container-images ([#315](https://github.com/huntridge-labs/argus/issues/315)) ([f3eec0f](https://github.com/huntridge-labs/argus/commit/f3eec0fcea4035c7f614da27e0e78207f9ecd753))
* **deps:** Update github-actions-minor-patch ([#314](https://github.com/huntridge-labs/argus/issues/314)) ([8bf0e0f](https://github.com/huntridge-labs/argus/commit/8bf0e0f663e7f4d31e99b6918259d1afcca45bb3))


## [1.8.0](https://github.com/huntridge-labs/argus/compare/1.7.0...1.8.0) (2026-07-02)

### Features

* **core:** machine-readable config surface for version-derived config UIs ([53301dd](https://github.com/huntridge-labs/argus/commit/53301dd19cd2920ade5f2b6e30c5d8c4b3c75325))

### Dependencies

* **deps:** bump the docker-all group across 2 directories with 2 updates ([#310](https://github.com/huntridge-labs/argus/issues/310)) ([0a08713](https://github.com/huntridge-labs/argus/commit/0a08713fc243b940bc17cd768ae78ea5176cf520))
* **deps:** Update container-images ([#308](https://github.com/huntridge-labs/argus/issues/308)) ([b91181a](https://github.com/huntridge-labs/argus/commit/b91181af34df817d575606be50ea7400893ff750))
* **deps:** Update github-actions-minor-patch ([#299](https://github.com/huntridge-labs/argus/issues/299)) ([0870eb0](https://github.com/huntridge-labs/argus/commit/0870eb0d0c59768fbb553afccaefa52257b25e3c))
* **deps:** update pytest requirement in the pip-all group ([#311](https://github.com/huntridge-labs/argus/issues/311)) ([670731d](https://github.com/huntridge-labs/argus/commit/670731d94e386e2b45cb24eafedc24863f7d2c0b))
* **deps:** Update tool-versions ([#309](https://github.com/huntridge-labs/argus/issues/309)) ([e2f9d4b](https://github.com/huntridge-labs/argus/commit/e2f9d4bceaae1e5929466717ec51865f1280dd99))


### Tests

* **config-options:** guard curated metadata against scanner renames ([7a75084](https://github.com/huntridge-labs/argus/commit/7a750842e000b75a45cc070109c8c05df98f51af))

## [1.7.0](https://github.com/huntridge-labs/argus/compare/1.6.0...1.7.0) (2026-06-24)

### Features

* **core:** surface installed add-ons in `argus --version` + scan provenance ([#306](https://github.com/huntridge-labs/argus/issues/306)) ([2907fdb](https://github.com/huntridge-labs/argus/commit/2907fdb35ecc59833db549084b47e1bbe954aaa6))

## [1.6.0](https://github.com/huntridge-labs/argus/compare/1.5.0...1.6.0) (2026-06-22)

### Features

* **plugins:** container sandbox prototype for untrusted third-party plugins ([#296](https://github.com/huntridge-labs/argus/issues/296)) ([c2deeaa](https://github.com/huntridge-labs/argus/commit/c2deeaa61e17b8598abf164b35cff9bb40e6fdb7))
* **viewers:** modern browser + TUI viewers and plugin seams ([#298](https://github.com/huntridge-labs/argus/issues/298)) ([0d45f74](https://github.com/huntridge-labs/argus/commit/0d45f74b311d9f1e3453390d1c478159aacc458f))

### Dependencies

* **deps:** bump commitizen in the npm-minor-patch group ([#303](https://github.com/huntridge-labs/argus/issues/303)) ([ce21a42](https://github.com/huntridge-labs/argus/commit/ce21a424d42d79a04a77774fc23f76b89199601c))
* **deps:** bump the docker-all group across 2 directories with 3 updates ([#304](https://github.com/huntridge-labs/argus/issues/304)) ([e9f5989](https://github.com/huntridge-labs/argus/commit/e9f5989eb0f7d0680b852ecb1b4d6218503bd2e1))
* **deps:** skip Python pre-release base images in Dependabot ([#295](https://github.com/huntridge-labs/argus/issues/295)) ([9d99b07](https://github.com/huntridge-labs/argus/commit/9d99b0769f0d5da697957b2c62a671b45f6d5e78)), closes [#290](https://github.com/huntridge-labs/argus/issues/290)
* **deps:** Update container-images ([#288](https://github.com/huntridge-labs/argus/issues/288)) ([a352d92](https://github.com/huntridge-labs/argus/commit/a352d924e5e1b9773c3eb1d2e8dc1ec2c89d4598))
* **deps:** Update container-images ([#300](https://github.com/huntridge-labs/argus/issues/300)) ([de76795](https://github.com/huntridge-labs/argus/commit/de7679536c141d6a7ae430b91b8d1868aab002b5))
* **deps:** update pytest requirement in the pip-all group ([#305](https://github.com/huntridge-labs/argus/issues/305)) ([d143878](https://github.com/huntridge-labs/argus/commit/d1438785fdbd8ccf736c268e49644a4f767e87ed))
* **deps:** Update tool-versions ([#289](https://github.com/huntridge-labs/argus/issues/289)) ([16fa8e6](https://github.com/huntridge-labs/argus/commit/16fa8e62fae5e45078497bfc5be7538d2a3d96dd))
* **deps:** Update tool-versions to v0.71.1 ([#301](https://github.com/huntridge-labs/argus/issues/301)) ([610b885](https://github.com/huntridge-labs/argus/commit/610b885c7f43ce5713a1060e1b437b56a9c542ac))


### Documentation

* **ai:** carry forward scopes.py + [#237](https://github.com/huntridge-labs/argus/issues/237) digest-binding prose ([#260](https://github.com/huntridge-labs/argus/issues/260)) ([6a64e3b](https://github.com/huntridge-labs/argus/commit/6a64e3ba8b576b92672c99e43465f49269fd2294)), closes [#226](https://github.com/huntridge-labs/argus/issues/226)
* **enterprise:** showcase Argus Enterprise + contact CTA ([#294](https://github.com/huntridge-labs/argus/issues/294)) ([40d2582](https://github.com/huntridge-labs/argus/commit/40d258216178ef076ba768170658534478b599a2))

### Tests

* **contract:** conformance tests for the argus.plugins.v1 public surface ([#297](https://github.com/huntridge-labs/argus/issues/297)) ([7054720](https://github.com/huntridge-labs/argus/commit/7054720b84f4f8d92394e06e5184770f8904b423))

## [1.5.0](https://github.com/huntridge-labs/argus/compare/1.4.1...1.5.0) (2026-06-15)

### Features

* **scanner-mumps:** support tree-sitter >=0.22 (Language pointer API) ([#249](https://github.com/huntridge-labs/argus/issues/249)) ([80a3dab](https://github.com/huntridge-labs/argus/commit/80a3dab977493d5fb0a4aedfa91a541760d565ec)), closes [#247](https://github.com/huntridge-labs/argus/issues/247)

### Bug Fixes

* **container:** authenticate to private registries via host docker login ([fbb2b15](https://github.com/huntridge-labs/argus/commit/fbb2b15119670695eb326d6bc537b5e02993d483))
* **container:** honor --no-timestamp so the composite action finds results ([568e694](https://github.com/huntridge-labs/argus/commit/568e69486e89f02da769b1a5a439eecee43b154a))
* **scanner-container-summary:** deprecate and forward to security-summary ([#258](https://github.com/huntridge-labs/argus/issues/258)) ([e1fc6fe](https://github.com/huntridge-labs/argus/commit/e1fc6fe133bff636fdc14de7dbb7fadfa566c90e)), closes [#251](https://github.com/huntridge-labs/argus/issues/251)

### Maintenance

* **ai:** migrate .ai/ AICaC context to the v2.0 schema ([#226](https://github.com/huntridge-labs/argus/issues/226)) ([5d62c51](https://github.com/huntridge-labs/argus/commit/5d62c518071e52d36a6f9e42d1a83842f9561186)), closes [#225](https://github.com/huntridge-labs/argus/issues/225) [#227](https://github.com/huntridge-labs/argus/issues/227) [#240](https://github.com/huntridge-labs/argus/issues/240) [#241](https://github.com/huntridge-labs/argus/issues/241) [#228](https://github.com/huntridge-labs/argus/issues/228) [#225](https://github.com/huntridge-labs/argus/issues/225)


### Tests

* **container:** cover host docker-login bridge for grype and syft ([97fc48b](https://github.com/huntridge-labs/argus/commit/97fc48b9b2e3f5407688c644fa07b14852656468))
* **container:** isolate no-creds trivy test from host docker login ([e22239f](https://github.com/huntridge-labs/argus/commit/e22239fa823becb5d2eba030c01a5feadc5bd0ea))

## [1.4.1](https://github.com/huntridge-labs/argus/compare/1.4.0...1.4.1) (2026-06-12)

### Bug Fixes

* **container:** fail fast on unresolved registry_auth credentials ([#255](https://github.com/huntridge-labs/argus/issues/255)) ([e986418](https://github.com/huntridge-labs/argus/commit/e986418b21411a5f7657143550780e602ea581fa)), closes [#253](https://github.com/huntridge-labs/argus/issues/253)
* **release:** single-source promoted image list so all scanners get tagged ([#256](https://github.com/huntridge-labs/argus/issues/256)) ([babd83b](https://github.com/huntridge-labs/argus/commit/babd83b6784fd0f5df4e1085d458c7191f8e7149)), closes [#255](https://github.com/huntridge-labs/argus/issues/255)

### Dependencies

* **deps:** Update github-actions-minor-patch ([#235](https://github.com/huntridge-labs/argus/issues/235)) ([554a53b](https://github.com/huntridge-labs/argus/commit/554a53b8dbc45e449b4fac8033d1914de35ff72f))


## [1.4.0](https://github.com/huntridge-labs/argus/compare/1.3.1...1.4.0) (2026-06-08)

### Features

* **attest:** sign the scan attestation with cosign (OpenVEX in-toto, opt-in) ([#244](https://github.com/huntridge-labs/argus/issues/244)) ([2109310](https://github.com/huntridge-labs/argus/commit/2109310c2d38c7cd36d02237a05a7195d21c7902)), closes [#242](https://github.com/huntridge-labs/argus/issues/242) [#237](https://github.com/huntridge-labs/argus/issues/237) [#240](https://github.com/huntridge-labs/argus/issues/240)
* **container:** bind scan results to the resolved image content digest ([#239](https://github.com/huntridge-labs/argus/issues/239)) ([92668a5](https://github.com/huntridge-labs/argus/commit/92668a584bbec3e03ab051d7db24d25978f0e59e)), closes [#237](https://github.com/huntridge-labs/argus/issues/237)
* **core:** record scanner toolchain provenance in scan results ([#243](https://github.com/huntridge-labs/argus/issues/243)) ([6b39a0f](https://github.com/huntridge-labs/argus/commit/6b39a0f99b472b6ddea9093dbd138aa8e9bce3a6)), closes [#237](https://github.com/huntridge-labs/argus/issues/237) [#241](https://github.com/huntridge-labs/argus/issues/241)
* **reporters:** OpenVEX output for container/SCA scans (spike, [#229](https://github.com/huntridge-labs/argus/issues/229)) ([#230](https://github.com/huntridge-labs/argus/issues/230)) ([b7501e4](https://github.com/huntridge-labs/argus/commit/b7501e488e49074513e0bc9fe6dc3f4bc4bfdadc))
* **reporters:** organize report output by scope (security/lint/supply-chain) ([#231](https://github.com/huntridge-labs/argus/issues/231)) ([988e29d](https://github.com/huntridge-labs/argus/commit/988e29db9a5f5ebdf9ae92b3b9a442a43fb6d09b)), closes [#229](https://github.com/huntridge-labs/argus/issues/229)
* **scanner-mumps:** MUMPS / M language SAST scanner (16 rules, call-graph foundation) ([#213](https://github.com/huntridge-labs/argus/issues/213)) ([bc2e939](https://github.com/huntridge-labs/argus/commit/bc2e939b2cda92c8839feb842582bae3735420ed))

### Bug Fixes

* **container:** scan daemon-present images by ref via docker: source ([#233](https://github.com/huntridge-labs/argus/issues/233)) ([#234](https://github.com/huntridge-labs/argus/issues/234)) ([5305b7a](https://github.com/huntridge-labs/argus/commit/5305b7a0ec825395715a66f2f93406a721ba6911))

### Dependencies

* **deps:** bump node ([#246](https://github.com/huntridge-labs/argus/issues/246)) ([de16ef8](https://github.com/huntridge-labs/argus/commit/de16ef820990b5ed34ecbb2acd421e462b34f821))
* **deps:** bump the npm-minor-patch group with 4 updates ([#245](https://github.com/huntridge-labs/argus/issues/245)) ([9b65035](https://github.com/huntridge-labs/argus/commit/9b65035cf13dff8a0bbdf450ebd726bf5be3ca19))
* **deps:** Update container-images to v1.15.5 ([#236](https://github.com/huntridge-labs/argus/issues/236)) ([a16e887](https://github.com/huntridge-labs/argus/commit/a16e887d6b1be72ece1be16c43806a8cb23c7b6a))
* **deps:** Update container-images to v3.2.531 ([#238](https://github.com/huntridge-labs/argus/issues/238)) ([d6d548f](https://github.com/huntridge-labs/argus/commit/d6d548fc933a7ff851616600fc0e3451de90ef76))


## [1.3.1](https://github.com/huntridge-labs/argus/compare/1.3.0...1.3.1) (2026-06-04)

### Bug Fixes

* **containers:** re-pin promptfoo to immutable version tag ([#232](https://github.com/huntridge-labs/argus/issues/232)) ([47285d3](https://github.com/huntridge-labs/argus/commit/47285d3535e8031c79a5e80e90193f8c4014d48f))

## [1.3.0](https://github.com/huntridge-labs/argus/compare/1.2.1...1.3.0) (2026-06-02)

### Features

* **lint-shell:** add shellcheck linter (closes [#191](https://github.com/huntridge-labs/argus/issues/191)) ([#206](https://github.com/huntridge-labs/argus/issues/206)) ([ca60c2b](https://github.com/huntridge-labs/argus/commit/ca60c2ba80dde85e8fe0f24e1a44be27ed37fba6))
* **scanner-gosec:** add gosec Go SAST scanner ([#207](https://github.com/huntridge-labs/argus/issues/207)) ([17d6f2d](https://github.com/huntridge-labs/argus/commit/17d6f2d192eb0483a0f0ccd091b924976f55a778)), closes [#189](https://github.com/huntridge-labs/argus/issues/189)
* **scanner-kics:** add KICS IaC scanner (closes [#188](https://github.com/huntridge-labs/argus/issues/188)) ([#205](https://github.com/huntridge-labs/argus/issues/205)) ([0d021a0](https://github.com/huntridge-labs/argus/commit/0d021a0e7be5bba080856e6e586a91ea834a7eba))
* **scanner-promptfoo:** add promptfoo LLM-security scanner ([#208](https://github.com/huntridge-labs/argus/issues/208)) ([4185c38](https://github.com/huntridge-labs/argus/commit/4185c385cf553a67298f127e08b6eace31cc4741)), closes [#89](https://github.com/huntridge-labs/argus/issues/89)
* **validate:** add --deep flag for live config validation ([#204](https://github.com/huntridge-labs/argus/issues/204)) ([a23e07e](https://github.com/huntridge-labs/argus/commit/a23e07e31c93fdbac0c3b26d28495a886bb136f3)), closes [186/#187](https://github.com/186/argus/issues/187) [#198](https://github.com/huntridge-labs/argus/issues/198)

### Bug Fixes

* **actions:** v1.2.x reusable-workflow regressions — install argus + invalid needs context ([#211](https://github.com/huntridge-labs/argus/issues/211), [#212](https://github.com/huntridge-labs/argus/issues/212)) ([#214](https://github.com/huntridge-labs/argus/issues/214)) ([09d1771](https://github.com/huntridge-labs/argus/commit/09d177125b26a50256c540727dcba2f0bc30da09))
* **ci:** disable AICaC auto-migrate/regenerate-index unsigned pushes ([#225](https://github.com/huntridge-labs/argus/issues/225)) ([5d95416](https://github.com/huntridge-labs/argus/commit/5d95416d40ecd3f57529609dc1b0d16e61969c36)), closes [#222](https://github.com/huntridge-labs/argus/issues/222)
* **ci:** pin AICaC action back to 0.3.0 (0.6.0 hard-requires .ai/ v2) ([#228](https://github.com/huntridge-labs/argus/issues/228)) ([021c028](https://github.com/huntridge-labs/argus/commit/021c028d951639cd9d407101ce1866e660d61a5d)), closes [#227](https://github.com/huntridge-labs/argus/issues/227) [#222](https://github.com/huntridge-labs/argus/issues/222) [#227](https://github.com/huntridge-labs/argus/issues/227)
* **container:** make smoke fixture world-readable for non-root scanner containers ([#210](https://github.com/huntridge-labs/argus/issues/210)) ([2b57be6](https://github.com/huntridge-labs/argus/commit/2b57be695ec2eeec2d3c3ab18f8ec338361acc23))

### Security Tools

* **deps:** Update dependency opengrep to v1.22.0 ([#216](https://github.com/huntridge-labs/argus/issues/216)) ([5da035c](https://github.com/huntridge-labs/argus/commit/5da035ca61cec634c2d76abcc47012e498cc5109))

### Dependencies

* **deps:** bump node ([#221](https://github.com/huntridge-labs/argus/issues/221)) ([9cbe4ed](https://github.com/huntridge-labs/argus/commit/9cbe4ed0c3eb60ee7d351657e03501eee16fc036))
* **deps:** Update github-actions-major ([#223](https://github.com/huntridge-labs/argus/issues/223)) ([9cab1dd](https://github.com/huntridge-labs/argus/commit/9cab1dd91f62dd39359692c87cfb5224cbc0953c))
* **deps:** Update github-actions-minor-patch ([#222](https://github.com/huntridge-labs/argus/issues/222)) ([0c2fed7](https://github.com/huntridge-labs/argus/commit/0c2fed7fdb28d9113a9738e02668d08feb5c4e73))
* **deps:** Update hashicorp/terraform Docker tag to v1.15.4 ([#215](https://github.com/huntridge-labs/argus/issues/215)) ([171fa0e](https://github.com/huntridge-labs/argus/commit/171fa0ef3ef88fea95a4367ef6a2ab77d84ce682))


### Tests

* **container:** registry-parametrized container-invocation smoke harness + PR gate ([#209](https://github.com/huntridge-labs/argus/issues/209)) ([4a8a9e3](https://github.com/huntridge-labs/argus/commit/4a8a9e30f6fadf9819b3fc6f2049633bd6c74917))

### Continuous Integration

* add Python 3.14 to the test/publish matrix and trove classifiers ([#224](https://github.com/huntridge-labs/argus/issues/224)) ([9085cd6](https://github.com/huntridge-labs/argus/commit/9085cd6fa5292561d7a02a1bbd9ea3d117b0f1bb)), closes [#222](https://github.com/huntridge-labs/argus/issues/222)
* **deps:** move github-actions updates from Dependabot to Renovate ([#220](https://github.com/huntridge-labs/argus/issues/220)) ([1d34ef9](https://github.com/huntridge-labs/argus/commit/1d34ef913eeea7d3ec55d5f4804feb3b346767a1)), closes [#196](https://github.com/huntridge-labs/argus/issues/196) [#11645](https://github.com/huntridge-labs/argus/issues/11645) [#13691](https://github.com/huntridge-labs/argus/issues/13691) [#196](https://github.com/huntridge-labs/argus/issues/196)
* **release:** make the publishing release manual-only (workflow_dispatch) ([#219](https://github.com/huntridge-labs/argus/issues/219)) ([63b875e](https://github.com/huntridge-labs/argus/commit/63b875ea8a1af940158d5aab6345eadcfc03f21a))
* remove obsolete update-pinned-tools workflow + unblock Dependabot github-actions ([#217](https://github.com/huntridge-labs/argus/issues/217), [#196](https://github.com/huntridge-labs/argus/issues/196)) ([#218](https://github.com/huntridge-labs/argus/issues/218)) ([c295dc4](https://github.com/huntridge-labs/argus/commit/c295dc43e76e5eca5815a1334950a75c9153e971)), closes [#216](https://github.com/huntridge-labs/argus/issues/216)

## [1.2.1](https://github.com/huntridge-labs/argus/compare/1.2.0...1.2.1) (2026-05-26)

### Bug Fixes

* **ci:** move renovate config to discoverable path and modernize managers (closes [#195](https://github.com/huntridge-labs/argus/issues/195)) ([#199](https://github.com/huntridge-labs/argus/issues/199)) ([617c386](https://github.com/huntridge-labs/argus/commit/617c38694154f300d2f747c9e14446a566ba47b1))
* **container:** honor execution.registry/registry_map for sub-scanner image pulls (closes [#186](https://github.com/huntridge-labs/argus/issues/186)) ([#187](https://github.com/huntridge-labs/argus/issues/187)) ([6ecbcc3](https://github.com/huntridge-labs/argus/commit/6ecbcc3dae9a493ff2653799ceccd7769df304a8))
* **supply-chain:** treat empty scanner output as zero findings, not parse error ([#185](https://github.com/huntridge-labs/argus/issues/185)) ([f5fd806](https://github.com/huntridge-labs/argus/commit/f5fd806ee99cc1b6c6bcf28db25ad99b80ef633b))

### Security Tools

* **deps:** bump clamav and eslint digests to track upstream republishes ([#198](https://github.com/huntridge-labs/argus/issues/198)) ([7e0a230](https://github.com/huntridge-labs/argus/commit/7e0a230a427cb3786e2cd774e706221b11998469))

### Dependencies

* **deps:** bump the docker-all group across 2 directories with 3 updates ([#194](https://github.com/huntridge-labs/argus/issues/194)) ([a5de592](https://github.com/huntridge-labs/argus/commit/a5de5928a05698876c54ceec4354718729c9c2fc))
* **deps:** Update container-images ([#201](https://github.com/huntridge-labs/argus/issues/201)) ([53fca89](https://github.com/huntridge-labs/argus/commit/53fca89014a2125b3e7e2c7a5452b19334919c60))
* **deps:** Update dependency pyyaml to v6.0.3 ([#202](https://github.com/huntridge-labs/argus/issues/202)) ([9180def](https://github.com/huntridge-labs/argus/commit/9180def0af68705b0857f55e413b282bd1f16957))
* **deps:** Update tool-versions ([#203](https://github.com/huntridge-labs/argus/issues/203)) ([7b6108d](https://github.com/huntridge-labs/argus/commit/7b6108d55c5fdb07ab2916a5241be9c5cc7044a1))

### Maintenance

* **release:** close release-it bumper gaps + bump stale version literals ([#184](https://github.com/huntridge-labs/argus/issues/184)) ([9626515](https://github.com/huntridge-labs/argus/commit/962651581776acf45617feb9ffa46e4957fa314a))


## [1.2.0](https://github.com/huntridge-labs/argus/compare/1.1.0...1.2.0) (2026-05-20)

### Features

* **container:** per-registry credential map for multi-registry auth ([b177c72](https://github.com/huntridge-labs/argus/commit/b177c72dc6833705c323ef2ec2393e9556ecd44c))
* **execution:** per-upstream registry mirrors via registry_map (closes [#178](https://github.com/huntridge-labs/argus/issues/178)) ([#179](https://github.com/huntridge-labs/argus/issues/179)) ([e36c39c](https://github.com/huntridge-labs/argus/commit/e36c39ccbfa2ab8944b11c556f736dd169eb1eba))

### Bug Fixes

* **config:** reject duplicate keys in argus.yml at load time (closes [#177](https://github.com/huntridge-labs/argus/issues/177)) ([#183](https://github.com/huntridge-labs/argus/issues/183)) ([b7ee308](https://github.com/huntridge-labs/argus/commit/b7ee3083b804e990d402326a8e4cd604dc5f1cd2))
* **container:** force Grype registry: source + log redacted cmd argv ([2a0a1d5](https://github.com/huntridge-labs/argus/commit/2a0a1d5feb23f463db70c4ea0231973ef745eee8)), closes [#180](https://github.com/huntridge-labs/argus/issues/180)
* **container:** forward registry credentials to Trivy/Grype/Syft sub-scanners ([f7618da](https://github.com/huntridge-labs/argus/commit/f7618da19cb9bb0782b63e5f3c5afdb26e782d10)), closes [#180](https://github.com/huntridge-labs/argus/issues/180)
* **security:** mitigate dogfood-scan findings (bandit B103/B310, lodash OSV) ([#175](https://github.com/huntridge-labs/argus/issues/175)) ([6c02a84](https://github.com/huntridge-labs/argus/commit/6c02a8444afb9a008ddd2211232b379aa163f44e))
* **update-check:** suppress bogus "1.1.0 → 1.0.1" downgrade notice (closes [#174](https://github.com/huntridge-labs/argus/issues/174)) ([#176](https://github.com/huntridge-labs/argus/issues/176)) ([3c93c52](https://github.com/huntridge-labs/argus/commit/3c93c521a6ef36972e75225b59f6b7f123a8fda7)), closes [#168-N](https://github.com/huntridge-labs/argus/issues/168-N)

### Security Tools

* **deps:** bump clamav digest to track upstream 1.5 republish ([#181](https://github.com/huntridge-labs/argus/issues/181)) ([700f91d](https://github.com/huntridge-labs/argus/commit/700f91d8878b7023ea38b7ba6b33e21cc3aab555))

### Maintenance

* **container:** demote invocation logs from INFO to DEBUG ([7873e38](https://github.com/huntridge-labs/argus/commit/7873e3888ee4022fd9e9e0c954914b732b1413e9))


## [1.1.0](https://github.com/huntridge-labs/argus/compare/1.0.1...1.1.0) (2026-05-17)

### Features

* **core:** PhaseResult + ScanResult.partial_failure for multi-phase scanners ([f0bc4b2](https://github.com/huntridge-labs/argus/commit/f0bc4b27b28ca2762e57d6b92e2d533898b93e0d)), closes [#169](https://github.com/huntridge-labs/argus/issues/169) [#170](https://github.com/huntridge-labs/argus/issues/170) [#169](https://github.com/huntridge-labs/argus/issues/169) [#170](https://github.com/huntridge-labs/argus/issues/170)

### Bug Fixes

* **cache:** distinguish "not cached" from "empty mount" in cache info ([#168](https://github.com/huntridge-labs/argus/issues/168)-M) ([d13e592](https://github.com/huntridge-labs/argus/commit/d13e592fb41f0ab1015e97d659dd7aea79f4ecb6)), closes [#168-M](https://github.com/huntridge-labs/argus/issues/168-M)
* **clamav:** drop clamav from CACHE_MOUNTS, refine cache-info note ([#168](https://github.com/huntridge-labs/argus/issues/168)-N, [#168](https://github.com/huntridge-labs/argus/issues/168)-M) ([180c72c](https://github.com/huntridge-labs/argus/commit/180c72c57817e837b69184ab42262326584e9719)), closes [#168-N](https://github.com/huntridge-labs/argus/issues/168-N) [#168-M](https://github.com/huntridge-labs/argus/issues/168-M)
* **clamav:** redirect freshclam db to /tmp so it can write ([#168](https://github.com/huntridge-labs/argus/issues/168)-N) ([05366bc](https://github.com/huntridge-labs/argus/commit/05366bcbe02627a7ebd8a3707315a7d600a090f7)), closes [#168-N](https://github.com/huntridge-labs/argus/issues/168-N) [#168-M](https://github.com/huntridge-labs/argus/issues/168-M)
* **classify:** exit non-zero when git diff itself fails ([#168](https://github.com/huntridge-labs/argus/issues/168)-J) ([811daa2](https://github.com/huntridge-labs/argus/commit/811daa2962e1942260cdca87a1845ce2b0cda189)), closes [#168-J](https://github.com/huntridge-labs/argus/issues/168-J)
* **cli:** correct surface inconsistencies and silence --quiet (issue [#168](https://github.com/huntridge-labs/argus/issues/168)-D) ([d7408b6](https://github.com/huntridge-labs/argus/commit/d7408b6c6163c06ab3553a48fa93b5c534d3d1d0)), closes [#168-D](https://github.com/huntridge-labs/argus/issues/168-D)
* **collect:** skip per-run timestamp dirs and the latest symlink ([#168](https://github.com/huntridge-labs/argus/issues/168)-L) ([e2aa06b](https://github.com/huntridge-labs/argus/commit/e2aa06bfddc12b130e1fc366e7ed11d3078af708)), closes [#168-L](https://github.com/huntridge-labs/argus/issues/168-L)
* **docsite:** TUI screenshots, nav titles + grouping, orphan pages, regen on bump ([#167](https://github.com/huntridge-labs/argus/issues/167)) ([ce1d580](https://github.com/huntridge-labs/argus/commit/ce1d580dd9609266ddcbb0f3affb3765eeb0fe9e))
* **engine:** cache permanent pull failures so inline retry skips ([#168](https://github.com/huntridge-labs/argus/issues/168)-H followup) ([67e1025](https://github.com/huntridge-labs/argus/commit/67e10253dfddc3931bbf6644e2c45f7bcfd41889)), closes [#168-H](https://github.com/huntridge-labs/argus/issues/168-H)
* **engine:** categorize container-pull failures, skip retry on permanent errors ([2d199ce](https://github.com/huntridge-labs/argus/commit/2d199ce9d7ccd93db95d6d55cb5eb3bfd6953c92))
* **lint-terraform:** per-phase PhaseResult, fail loudly when a phase can't run ([#169](https://github.com/huntridge-labs/argus/issues/169)) ([c2ae9b3](https://github.com/huntridge-labs/argus/commit/c2ae9b3e761b3e6aad2b02235227d0d614b6e959))
* **mcp:** advertise argus version on initialize ([#168](https://github.com/huntridge-labs/argus/issues/168)-O) ([40e6ddd](https://github.com/huntridge-labs/argus/commit/40e6dddfa1a6df396106d745860403df6f212a55)), closes [#168-O](https://github.com/huntridge-labs/argus/issues/168-O)
* **release:** derive schema version from __version__, widen bumper rules for docs ([2719900](https://github.com/huntridge-labs/argus/commit/2719900571ace221ded78290544889712d0fd7e4)), closes [#168-A](https://github.com/huntridge-labs/argus/issues/168-A) [#167-3](https://github.com/huntridge-labs/argus/issues/167-3) [#168](https://github.com/huntridge-labs/argus/issues/168) [#167](https://github.com/huntridge-labs/argus/issues/167)
* **reporters:** de-dup GitLab CC descriptions, JUnit type uses rule id ([#168](https://github.com/huntridge-labs/argus/issues/168)-G) ([b76cbd9](https://github.com/huntridge-labs/argus/commit/b76cbd9d384f155232ba14488791ad14aa9f1281)), closes [#168-G](https://github.com/huntridge-labs/argus/issues/168-G) [#168-G](https://github.com/huntridge-labs/argus/issues/168-G)
* **reporters:** fall back to built-in modules without entry-points ([#172](https://github.com/huntridge-labs/argus/issues/172)) ([5c9cc6b](https://github.com/huntridge-labs/argus/commit/5c9cc6b01acdd9f72e0cf69787356a9c5614fa17))
* **report:** follow argus-results/latest symlink when -r not specified ([#168](https://github.com/huntridge-labs/argus/issues/168)-K) ([d6486de](https://github.com/huntridge-labs/argus/commit/d6486ded82950c9d823aac95095dd984cad7c328)), closes [#168-K](https://github.com/huntridge-labs/argus/issues/168-K)
* **reporting:** emit Info row in markdown + --output-vars, sync validator with registry ([51757d8](https://github.com/huntridge-labs/argus/commit/51757d8bccb8b408eadb91d5450d35f90cb59b2a)), closes [#168-E](https://github.com/huntridge-labs/argus/issues/168-E) [#168-F](https://github.com/huntridge-labs/argus/issues/168-F)
* **scanners:** container surfaces partial-failure when no source configured ([#170](https://github.com/huntridge-labs/argus/issues/170)) ([9605356](https://github.com/huntridge-labs/argus/commit/96053566221c1c72569c0b51548c75b9b23ca0b1)), closes [#169](https://github.com/huntridge-labs/argus/issues/169)
* **scanners:** precondition errors don't trigger fallback dance ([#168](https://github.com/huntridge-labs/argus/issues/168)-I) ([d834c9a](https://github.com/huntridge-labs/argus/commit/d834c9afba4437e97e2931c0211c52be0d756f9b)), closes [#168-I](https://github.com/huntridge-labs/argus/issues/168-I) [#168-I](https://github.com/huntridge-labs/argus/issues/168-I)
* **security:** flip keep_raw default off, exclude argus-results from scans ([92edff5](https://github.com/huntridge-labs/argus/commit/92edff56c4d20640d175f99697e62304875a79f6)), closes [#168](https://github.com/huntridge-labs/argus/issues/168)
* **view:** add --path flag as argparse-safe escape hatch ([#168](https://github.com/huntridge-labs/argus/issues/168)-D5) ([512f954](https://github.com/huntridge-labs/argus/commit/512f95419cff5817cb0cdac8026ffffdf7016f2c)), closes [#168-D5](https://github.com/huntridge-labs/argus/issues/168-D5)

### Dependencies

* **deps:** bump the npm-major group across 1 directory with 4 updates ([bb14329](https://github.com/huntridge-labs/argus/commit/bb14329722de666ecba92b622f2905de844834c0))
* **deps:** bump the pip-all group with 2 updates ([312233b](https://github.com/huntridge-labs/argus/commit/312233bae9a0b17cea4b058299865452f6515115))


### Tests

* cover partial-failure paths in models, reporters, and lint-terraform ([f902e83](https://github.com/huntridge-labs/argus/commit/f902e83c9e05b953a782911a730c0d017277595b)), closes [#173](https://github.com/huntridge-labs/argus/issues/173)

### Continuous Integration

* gate push-main workflows against chore(release): commits ([84bcbd4](https://github.com/huntridge-labs/argus/commit/84bcbd4a74d0dd3f28e44827d67eaf2eccfbf022))

## [1.0.1](https://github.com/huntridge-labs/argus/compare/1.0.0...1.0.1) (2026-05-16)

### Bug Fixes

* **release:** tighten containers.py regex-bumper, repair 1.0.0 corruption ([dae65f0](https://github.com/huntridge-labs/argus/commit/dae65f044b7bfdc97b41b862f50675e48bec23b8))

## [1.0.0](https://github.com/huntridge-labs/argus/compare/0.7.2...1.0.0) (2026-05-16)

### ⚠ BREAKING CHANGES

* **release:** cosign verification command for Argus-owned images
must use --certificate-identity-regexp matching
`.github/workflows/release.yml@` rather than `publish-release.yml@`
for 1.0.0+ images. The argus SDK's built-in verifier is updated in
lock-step. External scripts running cosign verify directly must
update their regex. 0.7.x images remain verifiable with the old
regex.
* **ci:** Remove 22 workflows replaced by argus Python SDK.

Removed 15 scanner-*.yml thin wrappers, 6 compound orchestrators
(reusable-security-hardening, container-scan, dependency-scan,
infrastructure-scan, linting, container-scan-from-config), and
security-reusable-demo.

Refactored test-reusable-workflows.yml into argus SDK integration test.

Removed 5 example workflows that referenced deleted workflows.
Updated all documentation (README, QUICK-START, AGENTS, docs/,
.ai/ files) to position the SDK as primary interface with
composite actions as secondary for GitHub Actions users.

Updated docsite.yml, zizmor.yml, bug report template, and
agent skills to reflect the new architecture.

### Features

* **audit:** defensive redaction pass on log + manifest writes ([#148](https://github.com/huntridge-labs/argus/issues/148)) ([6dc1ba3](https://github.com/huntridge-labs/argus/commit/6dc1ba36428248d1f4d2d73991bcce2911f47519)), closes [#5](https://github.com/huntridge-labs/argus/issues/5)
* **browse:** interactive findings TUI + shared findings_view module ([#96](https://github.com/huntridge-labs/argus/issues/96)) ([1672957](https://github.com/huntridge-labs/argus/commit/1672957f84f818995abf1cabe9289c93fc3b9629))
* **ci:** add dogfood security scan workflow using argus SDK ([48221d0](https://github.com/huntridge-labs/argus/commit/48221d0900655ff54b8170cd12590b17fec8dedc))
* **ci:** add PR comment with aggregated container scan results ([f2c2bdc](https://github.com/huntridge-labs/argus/commit/f2c2bdc1332ad95a184de8a2e7fef53d92a3ad89))
* **ci:** add Python version matrix and version ref check to CI ([7d3eacd](https://github.com/huntridge-labs/argus/commit/7d3eacdaf10c082eb48272c13555bf7186642de4))
* **ci:** enable multi-arch container builds (amd64 + arm64) ([314b2cf](https://github.com/huntridge-labs/argus/commit/314b2cfd6b9211ba1e1db3d6f60d3bdfe3e0294f))
* **ci:** restore all reusable workflows powered by argus CLI ([46bb2f9](https://github.com/huntridge-labs/argus/commit/46bb2f94583564842bdc755dd180c863d11d9b4c))
* **ci:** rich container scan PR comment with severity breakdown ([be3ff25](https://github.com/huntridge-labs/argus/commit/be3ff2535b068b1b7fbb1d5772e2017588edff16))
* **ci:** unique dev versions for TestPyPI publishing ([293b6d7](https://github.com/huntridge-labs/argus/commit/293b6d79d2b0f024f37a2d306bba772585afb545)), closes [#88](https://github.com/huntridge-labs/argus/issues/88)
* **ci:** validate audit trail artifacts in PR pipeline ([df09432](https://github.com/huntridge-labs/argus/commit/df0943228355c41a5b5ec2012deda5cd3cbe2927))
* **ci:** validate built wheel with PR containers in build-containers ([0c6c246](https://github.com/huntridge-labs/argus/commit/0c6c246447713e38140cdc8389059069f2fa7fe2))
* **cli:** --registry-password-stdin and --zap-auth-password-stdin ([#145](https://github.com/huntridge-labs/argus/issues/145)) ([8e51955](https://github.com/huntridge-labs/argus/commit/8e5195528a4f05ee93a7ba4dd980ce895155dc6a)), closes [#2](https://github.com/huntridge-labs/argus/issues/2)
* **cli:** add --output-vars for machine-readable CI output ([68fb7d6](https://github.com/huntridge-labs/argus/commit/68fb7d65f8e67b31ecbdf0d7951b4928617593fd))
* **cli:** add scan spinner and verbose logger handling ([7c14f42](https://github.com/huntridge-labs/argus/commit/7c14f42455097874a15075fb987a91af1bb87cac))
* **cli:** add shell completion scripts and bin/argus entry point ([e183eae](https://github.com/huntridge-labs/argus/commit/e183eae112511316290767771bd369752413fde9))
* **cli:** add shell tab completion via argcomplete ([8e3a8d7](https://github.com/huntridge-labs/argus/commit/8e3a8d78206d003b5d538a0b8258d091cb87b47b))
* **cli:** background update check with pip-style notice ([#124](https://github.com/huntridge-labs/argus/issues/124)) ([3ccf528](https://github.com/huntridge-labs/argus/commit/3ccf52827256c4587a60793ca422548cec0dbc82))
* **cli:** dynamic completion via argus completion subcommand ([9479d17](https://github.com/huntridge-labs/argus/commit/9479d179d4cd1db0e2f7d11f0bcff8421c75093a))
* **cli:** surface missing tools after init and scan ([#92](https://github.com/huntridge-labs/argus/issues/92)) ([0638f8e](https://github.com/huntridge-labs/argus/commit/0638f8ee4107dd2ae81cc334ff6b63f3570fba4c))
* **containers:** mutually exclusive image vs dockerfile, per-target cleanup, IDE schema hint ([#121](https://github.com/huntridge-labs/argus/issues/121)) ([519afe0](https://github.com/huntridge-labs/argus/commit/519afe00ab3fb41ef8cd8024b46f9f26673374a3))
* **deps:** add Renovate config for container images and tool versions ([dfeeb7c](https://github.com/huntridge-labs/argus/commit/dfeeb7ca13d2e6303fa430499f850839dc82af59))
* **docker:** harden containers, add build/scan CI, container-first engine ([483870c](https://github.com/huntridge-labs/argus/commit/483870c3587be3f311c1ebcaacf3eabba911b50c))
* **engine:** add --exclude flag and auto-respect ignore files ([c788fce](https://github.com/huntridge-labs/argus/commit/c788fceb96b2468b7af7f65a2f85080fbd1a0ee6))
* **engine:** add --fail-fast, --timeout, and improved --list ([23912c3](https://github.com/huntridge-labs/argus/commit/23912c35f836d609c700880b0b434cbf46f253ad))
* **engine:** add scanner DB cache volume mounts for container runs ([7059af6](https://github.com/huntridge-labs/argus/commit/7059af6e858fd30d9dd9fb158f421283e8dfb0d6))
* **engine:** image pre-warming + lazy pulls ([#139](https://github.com/huntridge-labs/argus/issues/139)) ([efcce9f](https://github.com/huntridge-labs/argus/commit/efcce9f4ea9cb800eed4444fbe41b9a060c27ace))
* **engine:** parallel scanner execution via thread pool ([18676bb](https://github.com/huntridge-labs/argus/commit/18676bbb3ad2fe7c5fc763848b943a037216cc75))
* **engine:** per-scanner timing in audit trail and performance TODOs ([ead6e1d](https://github.com/huntridge-labs/argus/commit/ead6e1d130bfd5c135be3252c36d2c90cf154556))
* **engine:** support Docker, Podman, and nerdctl container runtimes ([c97e81c](https://github.com/huntridge-labs/argus/commit/c97e81c134bee1b9a63966c831e763ceb7207bfb))
* **engine:** tool version enforcement for supply chain integrity ([5fea42a](https://github.com/huntridge-labs/argus/commit/5fea42aacce4678ad7c29d82af1259a759a662f1))
* MCP tests, SCN schema port, skill refactor, and roadmap cleanup ([0350c3f](https://github.com/huntridge-labs/argus/commit/0350c3fefe4dd267588b80faf2f34c2687ceb9bf))
* **mcp:** add MCP server for AI assistant integration ([8412ec8](https://github.com/huntridge-labs/argus/commit/8412ec893a1caa8c1a0e179c6cc81d59a4ce2071))
* **mcp:** add unified security_review tool and cache freshness signals ([#102](https://github.com/huntridge-labs/argus/issues/102)) ([888a66e](https://github.com/huntridge-labs/argus/commit/888a66e0a6202464ad5d15cf8000543497a2137a))
* **mcp:** mature MCP server with 8 tools, 3 resources, 3 prompts ([d927c82](https://github.com/huntridge-labs/argus/commit/d927c8258f1b0e77be4ea5a88cf5e96bb7959d08))
* **models:** add from_dict() and integration tests for argus report ([21f3dd1](https://github.com/huntridge-labs/argus/commit/21f3dd13c28467ad16cd82020f9504633b9f41e8))
* multi-arch Dockerfiles, auto-detect config, and ARM64 support ([da1e224](https://github.com/huntridge-labs/argus/commit/da1e224f9fc764da458b6183c02645b60e86ec14))
* **preflight:** add CI preflight checks with living issue reporting ([fde3b97](https://github.com/huntridge-labs/argus/commit/fde3b973aa5ed5819a307ea692e211f9b4268a24))
* **pypi:** hardened pyproject.toml, publish workflow, and safety check ([9359b0f](https://github.com/huntridge-labs/argus/commit/9359b0ff3b5dd07b398d49695ce88e34ffd71ed5))
* **redact:** pattern-based second-pass safety net at Finding construction ([#138](https://github.com/huntridge-labs/argus/issues/138)) ([febe4d5](https://github.com/huntridge-labs/argus/commit/febe4d5710dceba534359f0a162eb40cf4283e57))
* **reporters:** add github, gitlab, and junit reporters ([#130](https://github.com/huntridge-labs/argus/issues/130)) ([4826be4](https://github.com/huntridge-labs/argus/commit/4826be4cb8bed319e598f2c6ed365e4774a706d0)), closes [#205](https://github.com/huntridge-labs/argus/issues/205)
* **reporters:** Info column in summary + hook exit propagation ([#158](https://github.com/huntridge-labs/argus/issues/158)) ([1727b87](https://github.com/huntridge-labs/argus/commit/1727b8776e04456824662a84598e1b6f24574ec1))
* **reporters:** plugin registration via Python entry-points ([#140](https://github.com/huntridge-labs/argus/issues/140)) ([5432155](https://github.com/huntridge-labs/argus/commit/54321557049b94af2b7b8c55fb52abcc6b2b9ba5))
* **scan-container:** support config-driven and manifest-file targets ([#112](https://github.com/huntridge-labs/argus/issues/112)) ([f4e39fd](https://github.com/huntridge-labs/argus/commit/f4e39fd2bd8ed1cd4808346649c0280abcc9815a))
* **scan:** accept a directory of SBOMs on --sbom ([6f57629](https://github.com/huntridge-labs/argus/commit/6f57629fd61d97b4c0a05b08b7cf685030231792))
* **scan:** emit canonical argus-results.json + persist raw scanner output (source + container) ([#116](https://github.com/huntridge-labs/argus/issues/116)) ([8d184d6](https://github.com/huntridge-labs/argus/commit/8d184d686172500c92290c3040890793ee00a935)), closes [#111](https://github.com/huntridge-labs/argus/issues/111)
* **scanner-container:** exposed-port surface as new sub-scanner ([#149](https://github.com/huntridge-labs/argus/issues/149)) ([7837c6e](https://github.com/huntridge-labs/argus/commit/7837c6e6f9c37c9a16453bb688d24a080679fba6))
* **scan:** support pre-built SBOM input via --sbom ([#94](https://github.com/huntridge-labs/argus/issues/94)) ([6e02525](https://github.com/huntridge-labs/argus/commit/6e025254b0c4f658ef42b11c0bdd6d00dc5060b2))
* **scn:** port tests to argus/tests/scn/ and thin action wrapper ([572c895](https://github.com/huntridge-labs/argus/commit/572c8950b7f25f77bddba0c11fd43d6ea4fb380e))
* **sdk:** add 6 linter modules — yaml, json, python, javascript, dockerfile, terraform ([7568ae4](https://github.com/huntridge-labs/argus/commit/7568ae4c73de7f47ad5b1d8d111faaa7a87176c2))
* **sdk:** add argus collect command for multi-job log aggregation ([43cdbd4](https://github.com/huntridge-labs/argus/commit/43cdbd4ec6f6ce995b1c7f80ffd6bbe691434c04))
* **sdk:** add argus container subcommand for container image scanning ([635ad1d](https://github.com/huntridge-labs/argus/commit/635ad1d456f1ee64c62d9ffb17d93bb0550fffa4))
* **sdk:** add argus core SDK with models, config, and engine ([3396a06](https://github.com/huntridge-labs/argus/commit/3396a06ec1194b0fbaa28ea5e42025ee6d01fdf7))
* **sdk:** add argus init, JSON schema, and sync skill file ([97ab23c](https://github.com/huntridge-labs/argus/commit/97ab23c9781dd6c50a883324f495e9bc1230b5a6))
* **sdk:** add ASCII art banner to argus init ([1d7dfe0](https://github.com/huntridge-labs/argus/commit/1d7dfe046f51fcfa9cbd698c727a6850dead6779))
* **sdk:** add audit module for structured logging and evidence trail ([3b76e93](https://github.com/huntridge-labs/argus/commit/3b76e93528562bb4089be5c0544680df55eb6e16))
* **sdk:** add comprehensive logging throughout the engine ([2245536](https://github.com/huntridge-labs/argus/commit/2245536271c6e8961662df82007b3b3d4bfac1a8))
* **sdk:** add config schema validation with argus validate command ([0102f3f](https://github.com/huntridge-labs/argus/commit/0102f3fc19c27767b469b098dce54daccc028606))
* **sdk:** add DAST lifecycle with auto port discovery from images ([3ee0123](https://github.com/huntridge-labs/argus/commit/3ee01237f79cad8192d36388bb0a896d7fd181a8))
* **sdk:** add Docker execution backend with container image registry ([c10ec32](https://github.com/huntridge-labs/argus/commit/c10ec325c0addb04f73e0440386580a828250eb2))
* **sdk:** add Dockerfiles and Dependabot config for container images ([fa48d7d](https://github.com/huntridge-labs/argus/commit/fa48d7d39aded787cc78e74a029cbd8a43f288e4))
* **sdk:** add reporters for terminal, markdown, SARIF, and JSON output ([0ac3b7d](https://github.com/huntridge-labs/argus/commit/0ac3b7dadd5204e7d51cbde9c785f77692deb4e3))
* **sdk:** add resource management to container engine ([eb11281](https://github.com/huntridge-labs/argus/commit/eb11281f6d5562cc46b5f3f86a30df7255499cd9))
* **sdk:** add scanner-specific help for argus scan <name> --help ([23630e9](https://github.com/huntridge-labs/argus/commit/23630e9d49a6cf64d2608c8a81c6e30db93ced50))
* **sdk:** fix CLI help UX and add auto-generated CLI docs ([ba4527e](https://github.com/huntridge-labs/argus/commit/ba4527ecb1037fd376b6e488c9a6a19fdc02be3f))
* **sdk:** improve validate with scanner breakdown, --check-tools, and --strict ([b2ac8f7](https://github.com/huntridge-labs/argus/commit/b2ac8f719101dc0acdb79983a158b7b6846f5b8d))
* **sdk:** interactive architecture map — one transformer, three consumers ([#163](https://github.com/huntridge-labs/argus/issues/163)) ([95c5f73](https://github.com/huntridge-labs/argus/commit/95c5f73b4f17bb5b001f23a5f23e307879a6084e)), closes [#arch-data](https://github.com/huntridge-labs/argus/issues/arch-data) [#39](https://github.com/huntridge-labs/argus/issues/39) [#39](https://github.com/huntridge-labs/argus/issues/39)
* **sdk:** log container image SHA256 digests for supply chain forensics ([36ac8b9](https://github.com/huntridge-labs/argus/commit/36ac8b9e2a1f344b3cbe760bb41875b46f935922))
* **sdk:** port all 10 scanner modules to argus SDK ([dbb4dd0](https://github.com/huntridge-labs/argus/commit/dbb4dd0bf5b189e47935f4822f582fdff89369a5))
* **sdk:** port SCN detector to argus classify subcommand ([1370ca5](https://github.com/huntridge-labs/argus/commit/1370ca5366772bbf102e0f9677f73354d0446f0e))
* **sdk:** refactor init banner to external file, add scroll effect and easter egg ([b9e4ac5](https://github.com/huntridge-labs/argus/commit/b9e4ac5003a99447a97897717976053ddecbfcc1))
* **sdk:** remote registry scanning without pulling images ([702de1b](https://github.com/huntridge-labs/argus/commit/702de1b5ec76a8654412168097adfca204991c12))
* **sdk:** thin wrapper PoC, CLI docs gate, and scripts restructure ([b13ce49](https://github.com/huntridge-labs/argus/commit/b13ce49d4abcf91910e6721b971b9222a1c8511f))
* **sdk:** timestamped run directories preserve scan history ([7bdaa9e](https://github.com/huntridge-labs/argus/commit/7bdaa9e69934e57b8e269f88fabb990bfb49f016))
* **sdk:** truecolor ASCII art banner for argus init ([738696c](https://github.com/huntridge-labs/argus/commit/738696c9c7b47251a0a48b46292c2b7b3f337e83))
* **secrets:** credential resolver + zap config-passthrough wiring ([#142](https://github.com/huntridge-labs/argus/issues/142)) ([b2266bf](https://github.com/huntridge-labs/argus/commit/b2266bf03083de5c03f2dff5c9819406dc593b5c))
* **serve:** SDK-hosted localhost web UI — argus serve ([#97](https://github.com/huntridge-labs/argus/issues/97)) ([b030717](https://github.com/huntridge-labs/argus/commit/b0307178323f531b6bb7cb9eeed8ab75f3e2e5b7)), closes [#findings-target](https://github.com/huntridge-labs/argus/issues/findings-target) [#0b0f0d](https://github.com/huntridge-labs/argus/issues/0b0f0d) [#111916](https://github.com/huntridge-labs/argus/issues/111916) [#16211c](https://github.com/huntridge-labs/argus/issues/16211c) [#84b852](https://github.com/huntridge-labs/argus/issues/84b852) [#dbe64c](https://github.com/huntridge-labs/argus/issues/dbe64c) [#eaf2ea](https://github.com/huntridge-labs/argus/issues/eaf2ea) [#9fb09f](https://github.com/huntridge-labs/argus/issues/9fb09f) [#1f2a22](https://github.com/huntridge-labs/argus/issues/1f2a22) [#0b0f0d](https://github.com/huntridge-labs/argus/issues/0b0f0d) [#0b0f0d](https://github.com/huntridge-labs/argus/issues/0b0f0d)
* **supply-chain:** cosign-verify argus images + security policy doc ([#146](https://github.com/huntridge-labs/argus/issues/146)) ([864c162](https://github.com/huntridge-labs/argus/commit/864c1622019e215d4a937eb261865e0d1ab9857f))
* **view-browser:** add /log scan-log viewer with level + search filters ([#107](https://github.com/huntridge-labs/argus/issues/107)) ([c68a1c9](https://github.com/huntridge-labs/argus/commit/c68a1c93ba6258b7d7b1d333de315801cd3aa1ea))
* **view-terminal:** mouse-first interactivity — clickable everything ([#162](https://github.com/huntridge-labs/argus/issues/162)) ([d3fdc2a](https://github.com/huntridge-labs/argus/commit/d3fdc2a959959729426b38b754bfaf78c809eb24)), closes [#159](https://github.com/huntridge-labs/argus/issues/159) [#161](https://github.com/huntridge-labs/argus/issues/161)
* **view-terminal:** multi-select for batch export and clipboard ([#131](https://github.com/huntridge-labs/argus/issues/131)) ([87a46c1](https://github.com/huntridge-labs/argus/commit/87a46c19c417d5edfdb70f34167b9412cdea7174)), closes [#293](https://github.com/huntridge-labs/argus/issues/293)
* **view-terminal:** scan-over-scan diff overlay (D keybind) ([#132](https://github.com/huntridge-labs/argus/issues/132)) ([db07a1e](https://github.com/huntridge-labs/argus/commit/db07a1e2c98c9b3a0120f5b68ca3b55765cd731c))
* **view:** config-aware remediation + always-emit canonical argus-results.json ([#111](https://github.com/huntridge-labs/argus/issues/111)) ([2a33913](https://github.com/huntridge-labs/argus/commit/2a3391322c6ac173f1726fd4fdcca138c3850f08))

### Bug Fixes

* **actions:** container format flag, checkov tuple parse, zap flag name ([c2142a2](https://github.com/huntridge-labs/argus/commit/c2142a29c6b1d1e3e55f29f0a1168a6ad6f7ce4c))
* **actions:** rename misleading 'Install Argus SDK' step to 'Install dependencies' ([54a6430](https://github.com/huntridge-labs/argus/commit/54a64303a46a71ee60014b669551997dcb140fed))
* **actions:** use repeated --format flag (argparse append mode) ([f2ff3e3](https://github.com/huntridge-labs/argus/commit/f2ff3e35e0f3ffc5dcd33d94ffc5f3f9d491072e))
* CI failures — lazy requests import, example paths, Docker E2E test ([f5829ae](https://github.com/huntridge-labs/argus/commit/f5829aee66a2f04e15b5ed960309c13ebc5dad05))
* **ci:** add mcp dependency to requirements.txt and guard test imports ([a1dba86](https://github.com/huntridge-labs/argus/commit/a1dba866106e00b0d348a1d256a6c4d00dafd917))
* **ci:** add packages:read to test-actions and build-containers ([ce6f339](https://github.com/huntridge-labs/argus/commit/ce6f339b1de627a76036ec56e076e369bbebc20a))
* **ci:** add SDK schema path to release-it version bumper ([93e6de3](https://github.com/huntridge-labs/argus/commit/93e6de39d9251d8083b8b7b6549f9d552a4b9bd2))
* **ci:** build custom images before scanning, remove || true masks ([9a2152f](https://github.com/huntridge-labs/argus/commit/9a2152f6ca89ba157e3dd7826115d9ec35981638))
* **ci:** correct pypa/gh-action-pypi-publish SHA to v1.9.0 ([e131abb](https://github.com/huntridge-labs/argus/commit/e131abbacbcbcc8758cebcfb1a3003ee4910a805))
* **ci:** fix container scan PR comment showing identical collapsed titles ([1c170da](https://github.com/huntridge-labs/argus/commit/1c170da3455eecef6e24bbba1dbccfda85244c8f))
* **ci:** install all enabled scanner tools in dogfood workflow ([9e874d0](https://github.com/huntridge-labs/argus/commit/9e874d04e51dc7249ddfaee84ff3f0b867e77007))
* **ci:** install argus in the docs workflow so the architecture page renders ([af9b57a](https://github.com/huntridge-labs/argus/commit/af9b57a6953350186e79314506f301cb1abea7aa)), closes [#163](https://github.com/huntridge-labs/argus/issues/163)
* **ci:** move PyPI publish to release.yml protected environment ([6d5931c](https://github.com/huntridge-labs/argus/commit/6d5931c6b073232875e582730c935a2f07f679ec))
* **ci:** remove continue-on-error from test-actions scanner jobs ([dc42607](https://github.com/huntridge-labs/argus/commit/dc42607342298dceb0dd08273926f1da782cbcf6))
* **ci:** separate security findings from test fixture noise in PR comment ([a81d32c](https://github.com/huntridge-labs/argus/commit/a81d32cdbf91b95b6da7c4b9c200cdd097c7adde))
* **ci:** update CLI test job for timestamped run directories ([16bd55d](https://github.com/huntridge-labs/argus/commit/16bd55d121e2e3fcc02c1521c1faf70c486e5c9e))
* **ci:** update pypa/gh-action-pypi-publish to v1.14.0 ([228cc2a](https://github.com/huntridge-labs/argus/commit/228cc2acd711a8f44854dee4a530c76e0940b90b))
* **ci:** use commit SHA for pypa/gh-action-pypi-publish (not tag SHA) ([37d1804](https://github.com/huntridge-labs/argus/commit/37d18043e0f50908b1ef0bd366527cb1c15ee364))
* **ci:** use run_number for unique TestPyPI dev versions ([8563aa7](https://github.com/huntridge-labs/argus/commit/8563aa78a1bb1e729266fca772a2408948458b5d))
* **cli:** add explicit compdef for zsh completion when sourced directly ([e2e83a4](https://github.com/huntridge-labs/argus/commit/e2e83a4bcecc30212cc6c569a175bafb87c7f712))
* **cli:** context-aware zsh completion per scanner type ([1ccdfd9](https://github.com/huntridge-labs/argus/commit/1ccdfd9476efff10b019002ab05a749d901b6f0c))
* **cli:** fix argus classify method name and markdown report generation ([ec50f0f](https://github.com/huntridge-labs/argus/commit/ec50f0f83ce5f3a8ef7b818e563ff6afbcc9b457))
* **cli:** rewrite zsh completion with proper state machine pattern ([d06adb0](https://github.com/huntridge-labs/argus/commit/d06adb089415474549460717282feb0da4c311a0))
* **cli:** suppress zsh completion warning on eval ([ce64d5f](https://github.com/huntridge-labs/argus/commit/ce64d5f660efac00983b5615d545cf7408e50010))
* **container-scanner:** handle empty/malformed grype output without traceback ([#114](https://github.com/huntridge-labs/argus/issues/114)) ([8be445d](https://github.com/huntridge-labs/argus/commit/8be445d567d9baa09203c4bc45a25ca4a167996c))
* **container:** apply Docker fallback to actual CLI code path ([cc0e892](https://github.com/huntridge-labs/argus/commit/cc0e892fb92580dfc9e2ea76680f37c337cc0bc2))
* **container:** handle Grype source-scheme prefix collisions in image refs ([#115](https://github.com/huntridge-labs/argus/issues/115)) ([d7c94dc](https://github.com/huntridge-labs/argus/commit/d7c94dc601380aa215ebdcc45d83b63bf05ad162))
* **container:** mount docker.sock for local images, surface scan failures ([4099890](https://github.com/huntridge-labs/argus/commit/4099890924f8c12c625c8516176d706ccf25b643))
* **container:** parse_container_config accepts unwrapped inner-mapping shape ([#113](https://github.com/huntridge-labs/argus/issues/113)) ([267e4be](https://github.com/huntridge-labs/argus/commit/267e4be01bd8f2fd7153072c4f2b4b56a1b2613c))
* **container:** pre-warm scanner DBs and update image pins ([33307eb](https://github.com/huntridge-labs/argus/commit/33307eb8b7955913c9cd88806fe1f420bcd36e11))
* **container:** surface dockerfile in artifacts and write argus-audit.json ([#123](https://github.com/huntridge-labs/argus/issues/123)) ([18f5d03](https://github.com/huntridge-labs/argus/commit/18f5d039bba4d78987bc002aaf688ab3f6c35d3c))
* **container:** wire exposure + services into the scan-container CLI path ([b1961ce](https://github.com/huntridge-labs/argus/commit/b1961cedad3c7d3df987a9da7a3119b70a706a0f))
* **dast:** support URL-based targets in DastEngine ([31e5cf0](https://github.com/huntridge-labs/argus/commit/31e5cf001b6f838cdac2d8442f6ef0dfd04042f0))
* **deps:** add 7-day stabilization delay and cover all Dockerfile tool versions ([3a822f9](https://github.com/huntridge-labs/argus/commit/3a822f9f8b57c1dfa912b90fbb8043f27f31a5f2))
* **dev:** improve local/devcontainer setup ([a8ea1fd](https://github.com/huntridge-labs/argus/commit/a8ea1fd59490a86cff0a7c8ae320a34590139e8d))
* **docker:** patch Alpine OS-level vulnerabilities in all images ([0ead1b3](https://github.com/huntridge-labs/argus/commit/0ead1b3e42136c3624d308006e662df9a27e56b8))
* **docker:** update tool versions and drop checkov from CLI image ([d9a01ca](https://github.com/huntridge-labs/argus/commit/d9a01ca2e2443e93810f59f14607f3b0fc6753f7))
* **docs:** remove hardcoded workflow nav from docsite builder ([80fd2e6](https://github.com/huntridge-labs/argus/commit/80fd2e6d92895652e0df773dd94e79432de51abe))
* dogfood scan now actually scans what we ship ([#106](https://github.com/huntridge-labs/argus/issues/106)) ([a3ad04a](https://github.com/huntridge-labs/argus/commit/a3ad04a7308d52e74e218934cd90e0cd3ebaa1f8))
* **engine:** auto backend falls back to local when container pull fails ([fbe3c94](https://github.com/huntridge-labs/argus/commit/fbe3c944c4450ce71bcc4fa6c8104514210e1881))
* **engine:** defer to scanner.scan when build_args is missing ([#120](https://github.com/huntridge-labs/argus/issues/120)) ([ff69b42](https://github.com/huntridge-labs/argus/commit/ff69b42a8bdb6bed4aad08f6a862dfc92e3fb600))
* **engine:** make container /output dir writable for non-root scanner users ([#110](https://github.com/huntridge-labs/argus/issues/110)) ([79def1a](https://github.com/huntridge-labs/argus/commit/79def1acb1d2387ceebd0a5b263ce43011444bcb))
* **engine:** pass credentials by name, not value, on docker run ([#144](https://github.com/huntridge-labs/argus/issues/144)) ([37e433d](https://github.com/huntridge-labs/argus/commit/37e433dc602f1b04e7dabec3955d88d9afa66d77)), closes [#1](https://github.com/huntridge-labs/argus/issues/1)
* **engine:** surface scanner exceptions as failure rows in canonical results ([#119](https://github.com/huntridge-labs/argus/issues/119)) ([927e572](https://github.com/huntridge-labs/argus/commit/927e57201d4327aaef0bf1a5ab50cba2789df193))
* **engine:** treat severity_threshold 'none' as no threshold ([486a784](https://github.com/huntridge-labs/argus/commit/486a784bf95bd9fa59f7d92c8c7c1314fa57737f))
* **examples:** drop unsupported inputs from scanner-zap / -container / -gitleaks usages ([#134](https://github.com/huntridge-labs/argus/issues/134)) ([7cfb89b](https://github.com/huntridge-labs/argus/commit/7cfb89b0ef51e4908d1a23c1ddcebbfb2059083c))
* **examples:** remove duplicate workflow, fix stale refs and README ([1bd9bca](https://github.com/huntridge-labs/argus/commit/1bd9bca6b97d52af5667a8cd64d07d0859c02772))
* **mcp:** print startup banner to stderr so the server isn't silent ([#99](https://github.com/huntridge-labs/argus/issues/99)) ([9613810](https://github.com/huntridge-labs/argus/commit/96138101dd78b25c203fce913ae2944410236f3a))
* **publish:** update dev versioning to ensure monotonic order for TestPyPI releases ([8c759a3](https://github.com/huntridge-labs/argus/commit/8c759a3427a5602924aa6b9400777760e62b44c5))
* **pypi:** correct documentation URL to GitHub Pages docsite ([a21f2d5](https://github.com/huntridge-labs/argus/commit/a21f2d5b9eb9801e6ad172631c84deee8f7c126a))
* **pypi:** sync pyproject.toml with website and correct license ([ad5bd83](https://github.com/huntridge-labs/argus/commit/ad5bd83433a6fe320503b7abca60741d7097b101))
* **release:** add package.json to release-it version bumper ([6b41048](https://github.com/huntridge-labs/argus/commit/6b41048d7f063c092e8f6ce98763243f57c2bbc7))
* **release:** drop redundant package.json regex-bumper rule ([afecbbd](https://github.com/huntridge-labs/argus/commit/afecbbdff36b3c7b28786c88dea44e175c0deeb1))
* **release:** install [all] extras so dry-run pytest can collect ([4576d21](https://github.com/huntridge-labs/argus/commit/4576d2176028ad8f7317a13dbdf6588293b8b81c))
* **sbom:** osv-scanner v2 compatibility and scanner robustness ([#95](https://github.com/huntridge-labs/argus/issues/95)) ([31c514d](https://github.com/huntridge-labs/argus/commit/31c514d1af487cf942a6f3f14f8fd468ed7811db))
* **sbom:** surface scanner failures, SPDX-2.1 and purl-coverage warnings ([2842544](https://github.com/huntridge-labs/argus/commit/284254446e4c879e9ce103dce7cdcda76cff149a))
* **scan:** make --sbom directory batches resilient to per-file failures ([e48b88a](https://github.com/huntridge-labs/argus/commit/e48b88ac6cd82157313487c1175d2d35fa45e247))
* **scanners:** auto-discover tool configs; make exclude merge correct ([#93](https://github.com/huntridge-labs/argus/issues/93)) ([7e3ad77](https://github.com/huntridge-labs/argus/commit/7e3ad77d3dd4bf682fc7341c23505de487b1e4de))
* **scanners:** correct execution-failure signaling and OSV container entrypoint ([#125](https://github.com/huntridge-labs/argus/issues/125)) ([651c10b](https://github.com/huntridge-labs/argus/commit/651c10b86f4bd770595c18a46335398807e9147f))
* **scanners:** document and fix 4 known scanner quirks ([111327c](https://github.com/huntridge-labs/argus/commit/111327cb63f57adada0523b1682b647f87535cce))
* **scanners:** pin OSV-Scanner to v2.3.5 and add image alias mapping ([7b8ae7d](https://github.com/huntridge-labs/argus/commit/7b8ae7de4351cea0f000eaec4ca7991b7e6dbaed))
* **scanners:** pre-pull Docker images and add container fallback ([e9db64e](https://github.com/huntridge-labs/argus/commit/e9db64e55f97e36bd290727a7b991dbb2c2fd2ef))
* **scn:** 6 classifier improvements from live testing ([91d22ce](https://github.com/huntridge-labs/argus/commit/91d22ce2e0cac5fb90c89001e14568344f7a9598))
* **sdk:** add universal post-scan exclude filter in engine ([0d7a83f](https://github.com/huntridge-labs/argus/commit/0d7a83fd13be07bdf51bb3e626a4f925449edbbf))
* **sdk:** derive container_args from config, not hardcoded values ([86db23c](https://github.com/huntridge-labs/argus/commit/86db23c478bc4853b80c86d22670ef733eaf556d))
* **sdk:** exclude active log file from audit manifest hash inventory ([089d7bd](https://github.com/huntridge-labs/argus/commit/089d7bdbb544350c5480f7ec3163b1959d13c6f1))
* **sdk:** fix --list flag using wrong attribute name in CLI ([6a5fd57](https://github.com/huntridge-labs/argus/commit/6a5fd57c8b5d3971d2d49229756360e2c3ecb7ab))
* **sdk:** remove hard disk floor, try scans and handle failures ([a54b081](https://github.com/huntridge-labs/argus/commit/a54b0811713028e42dfdfd311e316ed5525e3cc0))
* **sdk:** sync __version__ with version.yaml and add to release-it ([ee48bb4](https://github.com/huntridge-labs/argus/commit/ee48bb4f6b9fa0797cd4488f236237f23ab2b65c))
* **sdk:** validate scanner name with fuzzy 'did you mean?' suggestions ([3084f68](https://github.com/huntridge-labs/argus/commit/3084f685e83a59c1a85cc228da238ad24b0d7177))
* **security:** redact secret values at the scanner parser ([#101](https://github.com/huntridge-labs/argus/issues/101)) ([1324b7d](https://github.com/huntridge-labs/argus/commit/1324b7de06b581a93e3a1b4e01e7a31a42c90dec))
* **test-fixtures:** bump flask/werkzeug floor past known-CVE versions ([#160](https://github.com/huntridge-labs/argus/issues/160)) ([f893517](https://github.com/huntridge-labs/argus/commit/f893517223b5150ba366f111f40f97c6f554f9a2))
* **validate:** catch typos in containers config and close self-scan UX gaps ([#118](https://github.com/huntridge-labs/argus/issues/118)) ([0bf1a26](https://github.com/huntridge-labs/argus/commit/0bf1a26bee5c36f2baf00d17f86e6a1e10b690ad))
* **view-browser:** actually elevate header above main for dropdown overlay ([#108](https://github.com/huntridge-labs/argus/issues/108)) ([b6a7861](https://github.com/huntridge-labs/argus/commit/b6a786116751fa1813b54a8452912393fb868691)), closes [#105](https://github.com/huntridge-labs/argus/issues/105)
* **view-browser:** elevate header so Recent runs dropdown overlays main content ([#105](https://github.com/huntridge-labs/argus/issues/105)) ([3144137](https://github.com/huntridge-labs/argus/commit/31441375b3e05dc58795a6014436f98f64e3bc90))

### Dependencies

* **deps:** bump scanner tool versions to current latest stable ([#104](https://github.com/huntridge-labs/argus/issues/104)) ([fdd43e6](https://github.com/huntridge-labs/argus/commit/fdd43e68ba0f2a2cd467782b8132b892d49e64a9))

### Maintenance

* **.ai:** add commands to build local scanner images and update quick reference ([3da0a07](https://github.com/huntridge-labs/argus/commit/3da0a0744517dd8de704a53e8c5e259fb515b40c))
* **actions:** delete dead scripts and tests from container and zap ([bd3fc12](https://github.com/huntridge-labs/argus/commit/bd3fc12fbb52526637112859be65c188b28a8a06))
* **actions:** delete dead scripts and tests from refactored scanners ([9596469](https://github.com/huntridge-labs/argus/commit/959646996ec865b5c40024e7c43d99e9c29c30c1))
* **engine:** improve pull progress messaging and close roadmap items ([705ca60](https://github.com/huntridge-labs/argus/commit/705ca6099ed7b9769f4f88abda39eab80135ec1c))
* **release:** Phase 4 release-blocker cleanup ([#153](https://github.com/huntridge-labs/argus/issues/153)) ([c58fcd3](https://github.com/huntridge-labs/argus/commit/c58fcd3a96d423394567012740ef27640700c28a))
* **supply-chain:** pin Dockerfile FROMs, migrate to pnpm, raise Python dep floors ([#161](https://github.com/huntridge-labs/argus/issues/161)) ([3ff9155](https://github.com/huntridge-labs/argus/commit/3ff915588ec0321f1807b6a81141908aec9a4199)), closes [#151](https://github.com/huntridge-labs/argus/issues/151)
* **supply-chain:** pin every OFFICIAL_IMAGE to a [@sha256](https://github.com/sha256): digest ([#151](https://github.com/huntridge-labs/argus/issues/151)) ([a97643e](https://github.com/huntridge-labs/argus/commit/a97643e09126503a98854aebb90378684ea5ef2a))


### Documentation

* add argus.yml configuration reference ([ac9af33](https://github.com/huntridge-labs/argus/commit/ac9af332eb5686155825c4ab1e5a3d9ea488c105))
* add linter registration to CLAUDE.md, CONTRIBUTING.md, and AICaC ([cc60fd6](https://github.com/huntridge-labs/argus/commit/cc60fd6f310e4ac46a228a029b7d634a7fd2f443))
* add portability research and ADR-013 for cross-platform architecture ([1774613](https://github.com/huntridge-labs/argus/commit/17746130344402432d2c93aece54cc36252e33ab))
* add PyPI README, MCP docs, and AI context updates ([39e40d5](https://github.com/huntridge-labs/argus/commit/39e40d5cc16a4bdd19a898c6f82c43f0ec8fc053))
* **adr-021:** formalize SDK-vs-composite-action boundary; close roadmap [#206](https://github.com/huntridge-labs/argus/issues/206) ([#137](https://github.com/huntridge-labs/argus/issues/137)) ([317cbfe](https://github.com/huntridge-labs/argus/commit/317cbfe43a9392a63c7b9cbd50abd03f0e42643d))
* **adr-024:** decide scanner-zap config-passthrough; minimal action surface ([#141](https://github.com/huntridge-labs/argus/issues/141)) ([2a29eac](https://github.com/huntridge-labs/argus/commit/2a29eaca5cdc6ac795c6b746df86526fe8fd3512))
* **adr-025:** split OS-image scope — services sub-scanner in, VM-image out ([#157](https://github.com/huntridge-labs/argus/issues/157)) ([8002741](https://github.com/huntridge-labs/argus/commit/8002741007366a192c13d252119b0149fe4aa07a))
* **ai:** refresh .ai/ context for SDK-first reality ([fa22779](https://github.com/huntridge-labs/argus/commit/fa227794eab3d3cce3326d72334f967c209a7060)), closes [#111](https://github.com/huntridge-labs/argus/issues/111)
* audit pass on README, scanners.md, and .ai/architecture.yaml ([#155](https://github.com/huntridge-labs/argus/issues/155)) ([7cbd5ea](https://github.com/huntridge-labs/argus/commit/7cbd5eac5d417f1527da82621c95f15829551bd3))
* **cli:** clarify 'argus completion' help with reload step and Tab examples ([29e77b4](https://github.com/huntridge-labs/argus/commit/29e77b4280f8ec503b56c5d95bd02f396caadbba))
* close scanner-container scan_mode + gitleaks notify_users decisions ([#156](https://github.com/huntridge-labs/argus/issues/156)) ([12151c4](https://github.com/huntridge-labs/argus/commit/12151c493d2a072daaf4e68e4b17668b0a578e68))
* **developer:** add TestPyPI validation guide with Claude prompt ([b3a7f65](https://github.com/huntridge-labs/argus/commit/b3a7f656901fde81c06d99f19da3cc320baaa242))
* **developer:** document container image build and release lifecycle ([a4a293e](https://github.com/huntridge-labs/argus/commit/a4a293e750159c3845a67b973aa5177c2e3cf52a))
* **docsite:** SDK-first nav + CI peer integrations + completion setup ([#150](https://github.com/huntridge-labs/argus/issues/150)) ([8b8269d](https://github.com/huntridge-labs/argus/commit/8b8269dfcf6333df46a3d23a1cb3fe2a8c763607))
* **docsite:** version-aware GITHUB_BLOB ref instead of hardcoded main ([#152](https://github.com/huntridge-labs/argus/issues/152)) ([922c1c8](https://github.com/huntridge-labs/argus/commit/922c1c8f0805068a2d944fb517af1931e3e056b4)), closes [#150](https://github.com/huntridge-labs/argus/issues/150)
* **examples:** add SDK-based CI examples for 4 platforms ([7cd131f](https://github.com/huntridge-labs/argus/commit/7cd131fb64e65a55982734717cbcdd1386d3c631))
* **mcp:** per-client config + uvx zero-install + registry tracker ([#100](https://github.com/huntridge-labs/argus/issues/100)) ([66f849a](https://github.com/huntridge-labs/argus/commit/66f849a48732aaf777bde554f68113908f75d692))
* migration guide, CI integration pattern, and cleanup verification ([27f3cc6](https://github.com/huntridge-labs/argus/commit/27f3cc6c4dcece01b7da2d95762d82fa697d4562))
* **pypi:** add cover image to PyPI README via raw.githubusercontent.com ([bf0986b](https://github.com/huntridge-labs/argus/commit/bf0986bc098db384b5d0d681cb3660219e6bf905))
* **roadmap:** add build & dependency hygiene follow-ups ([1c42c88](https://github.com/huntridge-labs/argus/commit/1c42c8833d125cfe0e8168d1d408a12a01db7c19))
* **roadmap:** capture secret-handling audit + hardening PR queue ([#143](https://github.com/huntridge-labs/argus/issues/143)) ([cd0b13f](https://github.com/huntridge-labs/argus/commit/cd0b13ffe8d9dec1238f9dcc1212c2a4ee40bf80)), closes [#142](https://github.com/huntridge-labs/argus/issues/142)
* **roadmap:** close shipped scanner-zap config-passthrough items ([52a18ce](https://github.com/huntridge-labs/argus/commit/52a18ce50b7bfc39c457bd2160f04d3e37e79909)), closes [#142](https://github.com/huntridge-labs/argus/issues/142)
* **roadmap:** consolidate completed work, highlight 11 remaining items ([697e5db](https://github.com/huntridge-labs/argus/commit/697e5db8ac739392be290aad99a4beddc35f91cd))
* **roadmap:** mark 6 completed items, remove duplicate entry ([2f0ed9e](https://github.com/huntridge-labs/argus/commit/2f0ed9ed220502fd8748d4ba9e66981d289892ae))
* **roadmap:** mark shipped items as complete ([e4aa95d](https://github.com/huntridge-labs/argus/commit/e4aa95d648bd861726dc9a3537acecac5391d1a9))
* **roadmap:** track container port exposure + OS-image research item ([#147](https://github.com/huntridge-labs/argus/issues/147)) ([41305e9](https://github.com/huntridge-labs/argus/commit/41305e92d2326f2b6c7e5e0896c35b75c76c8164))
* **roadmap:** track DAST + container scanner regressions vs 0.6.8 ([#135](https://github.com/huntridge-labs/argus/issues/135)) ([12fc7cc](https://github.com/huntridge-labs/argus/commit/12fc7cc6a913f9c8cf635ef42ebbd3346cfd0978))
* **roadmap:** trim the SDK migration log for merge to main ([0463977](https://github.com/huntridge-labs/argus/commit/04639772550b097f2d6ec14fdc3892aa4fec9a93))
* **sdk:** add MCP server phase, CI config health to roadmap, ADR-015 ([d837b29](https://github.com/huntridge-labs/argus/commit/d837b299129c37dd901f3c9ffbccb5834c6d0cb1))
* **sdk:** add performance research items to roadmap ([7b9a355](https://github.com/huntridge-labs/argus/commit/7b9a3552f71678a42c6c423595f557c12fe171fd))
* **sdk:** add Phase 3 Docker execution backend design and ADR-014 ([6ec7779](https://github.com/huntridge-labs/argus/commit/6ec77798903e25b7c797c806ed9324326dcf6077))
* **sdk:** add post-PyPI cleanup items to roadmap ([5503570](https://github.com/huntridge-labs/argus/commit/55035703a75364f8ebd7d3e934b530508d147328))
* **sdk:** add SCN classifier improvement items to roadmap ([83d84c6](https://github.com/huntridge-labs/argus/commit/83d84c60b81913843c86c217c81404bef647849e))
* **sdk:** add SDK roadmap tracking remaining Phase 3-4 work ([a95e979](https://github.com/huntridge-labs/argus/commit/a95e979bab0aa28e7f4ca4e338ce41a934a2f44a))
* **sdk:** add testing strategy with ref lifecycle and argus-test plan ([0e9cb3a](https://github.com/huntridge-labs/argus/commit/0e9cb3ac21338b5f7368134f9c598b82635da127)), closes [#29](https://github.com/huntridge-labs/argus/issues/29)
* **sdk:** add TestPyPI flag removal to post-release checklist ([1e6b7a1](https://github.com/huntridge-labs/argus/commit/1e6b7a193faa4b456a8450b95058efa3afb46178))
* **sdk:** mark --exclude and report tests as complete on roadmap ([0395466](https://github.com/huntridge-labs/argus/commit/039546687544caef993e500b8df96699bd06b287))
* **sdk:** mark 10 more items complete on roadmap ([d9269d6](https://github.com/huntridge-labs/argus/commit/d9269d69d30e309a0e55d24bf2436d82b49f0b64))
* **sdk:** mark SCN detector port as complete on roadmap ([84f6843](https://github.com/huntridge-labs/argus/commit/84f68438a4f5a07e099f58923ca05f30c9043944))
* **sdk:** mark SDK docs as complete — covered by existing auto-generated references ([916022d](https://github.com/huntridge-labs/argus/commit/916022dc45df152d324479dfda028bebd58c17bb))
* **sdk:** reframe Phase 5 as agentic substrate (CLI + MCP + skill) ([0c3a69f](https://github.com/huntridge-labs/argus/commit/0c3a69f9ef9f02507ff11004c98a7916dabb5ab6))
* **sdk:** scope SCN detector port as argus classify subcommand ([e5b679e](https://github.com/huntridge-labs/argus/commit/e5b679e9f3a946119952ed5b08cc57c3f1573492))
* **sdk:** sync roadmap with all completed and remaining work ([8e8598a](https://github.com/huntridge-labs/argus/commit/8e8598af50a0ed066011ccd947eaeea4b12fc095))
* **sdk:** update roadmap — 8 of 10 scanner wrappers complete ([1be8d98](https://github.com/huntridge-labs/argus/commit/1be8d9848b922a2ba115f0c3b4cab217d775238d))
* **sdk:** update roadmap — PyPI publishing and container publishing complete ([eb0aa61](https://github.com/huntridge-labs/argus/commit/eb0aa61cd629718533f57f119d604727b5613422))
* **sdk:** update roadmap with linter module and wrapper completion ([4a5f055](https://github.com/huntridge-labs/argus/commit/4a5f055d33f2e99078507105d9739b7cf792f8a9))
* **sdk:** update roadmap with Phase 3 progress and completed items ([1ac7e41](https://github.com/huntridge-labs/argus/commit/1ac7e416efdb5ff81ccedc3c2401579b557f39d2))
* **sdk:** update roadmap with thin wrapper rollout progress ([5897543](https://github.com/huntridge-labs/argus/commit/58975437d04ce2632f55b40de678b1ccf7cf851f))
* **troubleshooting:** add docker troubleshooting guide ([#129](https://github.com/huntridge-labs/argus/issues/129)) ([9373f35](https://github.com/huntridge-labs/argus/commit/9373f356859f0524a56a341e214aa12b84c63f87)), closes [#125](https://github.com/huntridge-labs/argus/issues/125) [#125](https://github.com/huntridge-labs/argus/issues/125) [#623](https://github.com/huntridge-labs/argus/issues/623)
* update CLAUDE.md and CONTRIBUTING.md for SDK-first architecture ([5a64bbe](https://github.com/huntridge-labs/argus/commit/5a64bbe61f90c849a8356b69e0285b647eb49666))
* update install instructions for pip install argus-security ([04e01b7](https://github.com/huntridge-labs/argus/commit/04e01b7b2747ad48f6e1eb53062619f30785bd76))
* **view-terminal:** SVG screenshot pass + self-contained capture pipeline ([#159](https://github.com/huntridge-labs/argus/issues/159)) ([a64d841](https://github.com/huntridge-labs/argus/commit/a64d841e29617040cda5bae457c601db4e443ed0))
* **zap:** deprecation note in action.yml + 0.6.x → 1.x migration guide ([#154](https://github.com/huntridge-labs/argus/issues/154)) ([c365d16](https://github.com/huntridge-labs/argus/commit/c365d16734c72e1107981e33158b4a3752be02a3)), closes [#136](https://github.com/huntridge-labs/argus/issues/136)

### Code Refactoring

* **actions:** remove manual tool installs — SDK auto-sources via Docker ([f9f8435](https://github.com/huntridge-labs/argus/commit/f9f8435df195ed2631ec81d75a481efa5a30968e))
* **actions:** thin wrapper for all 6 linter actions ([c47b89a](https://github.com/huntridge-labs/argus/commit/c47b89a781a04655fec22ac77056228973437caf))
* **actions:** thin wrapper for container and zap — all 10 scanners complete ([e6f2e95](https://github.com/huntridge-labs/argus/commit/e6f2e95528a5926ea14c02ed393ca53ccb4c2b52))
* **actions:** thin wrapper rollout for gitleaks, osv, checkov ([4bd6536](https://github.com/huntridge-labs/argus/commit/4bd653617bad1065df775500c8eb87e7a9990638))
* **actions:** thin wrapper rollout for opengrep, clamav, trivy-iac, supply-chain ([6e539ed](https://github.com/huntridge-labs/argus/commit/6e539ed44ae71f2fd54794d63bf6cedbb59ab299))
* **ci:** consolidate container build/scan/test into one workflow ([0417453](https://github.com/huntridge-labs/argus/commit/041745326ac9d315af5bdb8602655ce33438242e))
* **ci:** remove deprecated scanner wrapper and orchestrator workflows ([1a0cb24](https://github.com/huntridge-labs/argus/commit/1a0cb2472fa89ef9be55cc490c147074ea413f7d))
* **ci:** remove manual tool installs from workflows ([372a340](https://github.com/huntridge-labs/argus/commit/372a3408160d0dff794831f1c678d1369c92a473))
* **ci:** split release and publish into tag-triggered workflow ([afcc37c](https://github.com/huntridge-labs/argus/commit/afcc37c4107b025dc3fdc83d249926a64c24025c))
* **ci:** use argus reporter and comment-pr action for container scans ([a840c69](https://github.com/huntridge-labs/argus/commit/a840c6954aaffe2a6bb7412e77012ec30189e3fd))
* **cli:** unify browse/serve into a single `argus view` command ([#103](https://github.com/huntridge-labs/argus/issues/103)) ([b969cd2](https://github.com/huntridge-labs/argus/commit/b969cd2519b269450a57fa25a2410ea27b93847a))
* **deps:** convert renovate.json to renovate.yaml ([2207201](https://github.com/huntridge-labs/argus/commit/2207201bd927641e50fbdc856e378d293501d39d))
* **init:** drop --platform, enhance detection, add linter support ([bb27c1f](https://github.com/huntridge-labs/argus/commit/bb27c1f2a817553a7410d13ccf910aac02b77151))
* **linters:** FileDiscoveryScanner template + shared docker-fallback helper ([#133](https://github.com/huntridge-labs/argus/issues/133)) ([b83585d](https://github.com/huntridge-labs/argus/commit/b83585da2d6f53186773da660877adf6b970b529))
* **linting-summary:** apply silent-failure audit (status table + gating) ([#128](https://github.com/huntridge-labs/argus/issues/128)) ([eb3c751](https://github.com/huntridge-labs/argus/commit/eb3c751f3be6b957d440e4801723b9866fb3e282)), closes [#91](https://github.com/huntridge-labs/argus/issues/91)
* **scanners:** unify tool_version + scan + build_args into a single SDK pattern ([#117](https://github.com/huntridge-labs/argus/issues/117)) ([4f03e7b](https://github.com/huntridge-labs/argus/commit/4f03e7bbe61115a122ea485b0e92be6de15a2509))
* **sdk:** auto-discover config and simplify all action wrappers ([d597dd6](https://github.com/huntridge-labs/argus/commit/d597dd6949755df88614c887de348af9d9bdb368))
* **sdk:** collapse container into argus scan container ([ca296a3](https://github.com/huntridge-labs/argus/commit/ca296a356849234e1169f59822f31e5344bbe08c))
* **wrappers:** close silent-failure paths in reusable-security-hardening ([#91](https://github.com/huntridge-labs/argus/issues/91)) ([35e993c](https://github.com/huntridge-labs/argus/commit/35e993cb2f7d57b7d8693d9ee298140f9273e96b))
* **wrappers:** install-from-source pattern, bin/argus removal, ADR-019 + CI guard ([#126](https://github.com/huntridge-labs/argus/issues/126)) ([2c5c8b4](https://github.com/huntridge-labs/argus/commit/2c5c8b41fc89e67871c2a063dc0643dfa3194e50)), closes [#201](https://github.com/huntridge-labs/argus/issues/201) [#125](https://github.com/huntridge-labs/argus/issues/125)

### Tests

* add E2E tests, module routing tests, and image manifest CI check ([51a44a8](https://github.com/huntridge-labs/argus/commit/51a44a8106465720a3021c4f69da05c75571cca3))
* add pytest tests for version refs, action schemas, and security summary ([456b7fb](https://github.com/huntridge-labs/argus/commit/456b7fb3e69b7566f9e9c70369fb7cd26e56bb24))
* close testing gaps — Docker E2E, container dedup, --version ([3639040](https://github.com/huntridge-labs/argus/commit/3639040f18226b04b7bf8ada01593e32bfc05ff7))
* **engine:** add 33 tests for exclusion system ([21bb376](https://github.com/huntridge-labs/argus/commit/21bb37654adc4e4a4e435685de8b8eaed7ec7ffe))
* **engine:** add tests for fail-fast, timeout, and severity 'none' fix ([3a39dfc](https://github.com/huntridge-labs/argus/commit/3a39dfc80e5a5a92469ed57b465dcab34eab8caa))
* fix E2E tests and exclude [@slow](https://github.com/slow) from default pytest run ([b9167da](https://github.com/huntridge-labs/argus/commit/b9167da4544e2619c1bed87aca1c53ee69464a60))
* **sdk:** add 134 tests for container, DAST, CLI, and scanner coverage ([9c1224a](https://github.com/huntridge-labs/argus/commit/9c1224ab9f56d9bcdd8e3c50c5e413fed2160730))
* **sdk:** add comprehensive test suite and update project config ([cd8d18f](https://github.com/huntridge-labs/argus/commit/cd8d18f4a3ed9c4290aaf69102063cbf0cec05df))
* **sdk:** add integration tests for CLI, engine Docker paths, and supply chain config ([1454a09](https://github.com/huntridge-labs/argus/commit/1454a0960e75ae83901a6084df70afa52253ae46))
* **sdk:** add tests for Docker execution backend and container registry ([55d1f07](https://github.com/huntridge-labs/argus/commit/55d1f0707d56c311b138549e341d832ee9facfb2))

### Continuous Integration

* audit example with-keys against current action.yml input contracts ([#136](https://github.com/huntridge-labs/argus/issues/136)) ([106bfbd](https://github.com/huntridge-labs/argus/commit/106bfbd724d5bd6a49b51377492c5491680d72e6)), closes [#134](https://github.com/huntridge-labs/argus/issues/134)
* **ghcr:** nightly cleanup of non-semver tags ([4614ad4](https://github.com/huntridge-labs/argus/commit/4614ad47d072c2feabfc3fa9456b82fe0900564d))
* **release:** build-once-promote-everywhere release pipeline ([6f2e111](https://github.com/huntridge-labs/argus/commit/6f2e11197093b26a24d131ccb8c72081c4d5b22a))
* shared argus_smoke.sh helper retries the GHA Python 3.13 SIGSEGV flake everywhere ([#127](https://github.com/huntridge-labs/argus/issues/127)) ([849b6df](https://github.com/huntridge-labs/argus/commit/849b6df45653c6210eef2a57148fbe80aa3f4995)), closes [#125](https://github.com/huntridge-labs/argus/issues/125) [#126](https://github.com/huntridge-labs/argus/issues/126)
* trigger pipeline to verify GHCR public container pulls ([d90e617](https://github.com/huntridge-labs/argus/commit/d90e617a87586f7723bc59ed58cc715a039b4b16))

## [0.7.2](https://github.com/huntridge-labs/argus/compare/0.7.1...0.7.2) (2026-04-17)

### Bug Fixes

* **container-scan:** update argus checkout ref to 0.7.1 and add ([67f2a9f](https://github.com/huntridge-labs/argus/commit/67f2a9ff3b2af53ece6f43d0d9df748205c60f53))

## [0.7.1](https://github.com/huntridge-labs/argus/compare/0.7.0...0.7.1) (2026-04-17)

### Bug Fixes

* add python-slugify ([72f203e](https://github.com/huntridge-labs/argus/commit/72f203e3bcbe50929d2d71aa5a11b140177589dc))
* add python-slugify dep and CLI tests for coverage ([74583cb](https://github.com/huntridge-labs/argus/commit/74583cbf5a9fb7e259ea63f7814f7b3651524d8f))
* **ci:** restore git push credentials for docs deployment ([2ff8593](https://github.com/huntridge-labs/argus/commit/2ff859310a1d96d01aad4a040b8e0aeb55616725))
* **container-scan:** sanitize container names with python-slugify ([98b44c9](https://github.com/huntridge-labs/argus/commit/98b44c9ff478a60b95b0f7d7160aebfa55c8e7ae))

## [Unreleased]

### Bug Fixes

* **container-scan:** sanitize container names with python-slugify to handle problematic directory names (`.devcontainer`, special chars, unicode)

## [0.7.0](https://github.com/huntridge-labs/argus/compare/0.6.8...0.7.0) (2026-04-10)

### Features

* **scanner-supply-chain:** add GitHub Actions workflow security scanner ([253f128](https://github.com/huntridge-labs/argus/commit/253f12807a37f87b86d9470186847f8acdb33e11))
* **scanner-supply-chain:** integrate supply chain scanner into reusable workflow ([acd6996](https://github.com/huntridge-labs/argus/commit/acd69966f7d8b3ddf375ea65c3725ee6958a867f))
* **skills:** add GHES and local act guidance ([f69ab65](https://github.com/huntridge-labs/argus/commit/f69ab6572e726b2835f65e84cb3189953b2cf176))
* **skills:** add local Argus scanner selection skill ([a74d7a8](https://github.com/huntridge-labs/argus/commit/a74d7a8fb3e4d34fda18adfc9cdd569939dff615))

### Bug Fixes

* **ci:** restore git push credentials for release workflow ([8ceb5d6](https://github.com/huntridge-labs/argus/commit/8ceb5d63839aedd0d6dd1eb4172eccb0058a40b6))
* **security:** remediate HIGH supply chain findings from zizmor scan ([#85](https://github.com/huntridge-labs/argus/issues/85)) ([8faab89](https://github.com/huntridge-labs/argus/commit/8faab89fcb5b29cf09c287ad668fb156894438ce))
* **security:** remediate MEDIUM/LOW supply chain findings ([5efdd5d](https://github.com/huntridge-labs/argus/commit/5efdd5db981c8a1aa97046b81ed0a4e86f205b5b))

### Security Tools

* **deps:** bump bridgecrewio/checkov-action ([#81](https://github.com/huntridge-labs/argus/issues/81)) ([4af34c9](https://github.com/huntridge-labs/argus/commit/4af34c98009340663700d7e44c32e08b51a0d2ab))

### Dependencies

* **deps:** bump docker/login-action in /.github/actions/scanner-zap ([#79](https://github.com/huntridge-labs/argus/issues/79)) ([b5db6ee](https://github.com/huntridge-labs/argus/commit/b5db6eecac8d45904eca6ee0cbec29237430d2de))

### Maintenance

* **scanner-supply-chain:** escape actionlint format template for GitHub Actions ([f6fb3a8](https://github.com/huntridge-labs/argus/commit/f6fb3a8e3e92107bd2e238769e3b914fea20c58f))


### Documentation

* **ai:** add release git push credential error pattern ([d7ad5e7](https://github.com/huntridge-labs/argus/commit/d7ad5e75fd8743bd05cc2350c702b437ad93259a))

## [0.6.8](https://github.com/huntridge-labs/argus/compare/0.6.7...0.6.8) (2026-04-02)

### Documentation

* **readme:** update banner and add link to site ([#62](https://github.com/huntridge-labs/argus/issues/62)) ([f8e1d5f](https://github.com/huntridge-labs/argus/commit/f8e1d5f4789e34322c80b1305985458f201fc40e))

## [0.6.7](https://github.com/huntridge-labs/argus/compare/0.6.6...0.6.7) (2026-03-31)

### Security Tools

* **deps:** bump bridgecrewio/checkov-action ([#69](https://github.com/huntridge-labs/argus/issues/69)) ([82abbf0](https://github.com/huntridge-labs/argus/commit/82abbf0aa86db6ea3864566de2f0d75881e65c0c))
* **deps:** bump github/codeql-action ([#67](https://github.com/huntridge-labs/argus/issues/67)) ([912db1d](https://github.com/huntridge-labs/argus/commit/912db1d51ec217e79d4654c321b69a2c2eed074b))
* **deps:** bump github/codeql-action ([#68](https://github.com/huntridge-labs/argus/issues/68)) ([86fb109](https://github.com/huntridge-labs/argus/commit/86fb109a7d5ad31850e6f418c2d8ae83e180c564))
* **deps:** bump github/codeql-action ([#70](https://github.com/huntridge-labs/argus/issues/70)) ([5faa480](https://github.com/huntridge-labs/argus/commit/5faa4808971b437169d4a174146ae13bebb7838c))
* **deps:** bump github/codeql-action ([#71](https://github.com/huntridge-labs/argus/issues/71)) ([36b607e](https://github.com/huntridge-labs/argus/commit/36b607e4de5bc53c611ba35b81e7d2846a9b3663))
* **deps:** bump github/codeql-action ([#72](https://github.com/huntridge-labs/argus/issues/72)) ([f0cba4a](https://github.com/huntridge-labs/argus/commit/f0cba4a5511647a89b121b654bf9ec0fe02c6fa2))
* **deps:** bump github/codeql-action ([#73](https://github.com/huntridge-labs/argus/issues/73)) ([a955f66](https://github.com/huntridge-labs/argus/commit/a955f663ee021497130b0daaa66b68af09fe1d31))
* **deps:** bump github/codeql-action ([#76](https://github.com/huntridge-labs/argus/issues/76)) ([58e050a](https://github.com/huntridge-labs/argus/commit/58e050ad443568801f34c92bcef9d29c81d0e892))
* **deps:** bump github/codeql-action in /.github/actions/scanner-osv ([#75](https://github.com/huntridge-labs/argus/issues/75)) ([573ef18](https://github.com/huntridge-labs/argus/commit/573ef1876a3b61ed3df4a66818bbbea4a303bc5e))

### Dependencies

* **deps:** bump @j-ulrich/release-it-regex-bumper from 5.3.1 to 5.4.0 ([#64](https://github.com/huntridge-labs/argus/issues/64)) ([5120640](https://github.com/huntridge-labs/argus/commit/5120640cf0845af59561b1e5596629e588fbf668))
* **deps:** bump conventional-changelog-conventionalcommits ([#65](https://github.com/huntridge-labs/argus/issues/65)) ([3c98b18](https://github.com/huntridge-labs/argus/commit/3c98b1809a63505ec3b32a4406ba0a2dad4bab42))
* **deps:** bump google/osv-scanner-action ([#74](https://github.com/huntridge-labs/argus/issues/74)) ([b3ffb9c](https://github.com/huntridge-labs/argus/commit/b3ffb9c9837be81a2da90f0b53ca41ca66e4c30d))
* **deps:** bump the github-actions-major group across 1 directory with 2 updates ([#66](https://github.com/huntridge-labs/argus/issues/66)) ([ac15423](https://github.com/huntridge-labs/argus/commit/ac1542389a216e5a2063f8a07975880f14168c96))


## [0.6.6](https://github.com/huntridge-labs/argus/compare/0.6.5...0.6.6) (2026-03-30)

### Bug Fixes

* **ai-summary:** resolve run ID via head SHA lookup ([#61](https://github.com/huntridge-labs/argus/issues/61)) ([b5f4d45](https://github.com/huntridge-labs/argus/commit/b5f4d459948cb7478111385081768f34aa382e98))

## [0.6.5](https://github.com/huntridge-labs/argus/compare/0.6.4...0.6.5) (2026-03-25)

### Bug Fixes

* **ai-summary:** resolve gh api --arg flag error in run lookup ([d395621](https://github.com/huntridge-labs/argus/commit/d395621b8c4ee613221973e178e76b3158f60782))

## [0.6.4](https://github.com/huntridge-labs/argus/compare/0.6.3...0.6.4) (2026-03-22)

### Continuous Integration

* pin all external GitHub Actions to commit SHAs ([8bb7a67](https://github.com/huntridge-labs/argus/commit/8bb7a67815d9ded5921b4eca49f6dcd1aeffebcf))

## [0.6.3](https://github.com/huntridge-labs/argus/compare/0.6.2...0.6.3) (2026-03-21)

### Documentation

* fix incorrect workflow references and broken example links ([7e7b40e](https://github.com/huntridge-labs/argus/commit/7e7b40edb390a7321ed5897df49bf201ca566159))

## [0.6.2](https://github.com/huntridge-labs/argus/compare/0.6.1...0.6.2) (2026-03-21)

### Security Tools

* **deps:** bump anchore/sbom-action ([#51](https://github.com/huntridge-labs/argus/issues/51)) ([3d7b538](https://github.com/huntridge-labs/argus/commit/3d7b5380278dff28bb8f23202d01535e99eae626))
* **deps:** bump anchore/sbom-action in /.github/actions/scanner-syft ([#53](https://github.com/huntridge-labs/argus/issues/53)) ([c0b1a12](https://github.com/huntridge-labs/argus/commit/c0b1a12ab7bcfb347e679fb2c4f83571b1731155))
* **deps:** bump aquasecurity/setup-trivy ([#54](https://github.com/huntridge-labs/argus/issues/54)) ([0a5d093](https://github.com/huntridge-labs/argus/commit/0a5d09363a236603a24c6ae0b29c594314882b96))
* **deps:** bump aquasecurity/trivy-action ([#52](https://github.com/huntridge-labs/argus/issues/52)) ([539da06](https://github.com/huntridge-labs/argus/commit/539da06d41d6823ddca6f94fdb410ac8cc8c7a5e))
* **deps:** bump bridgecrewio/checkov-action ([#50](https://github.com/huntridge-labs/argus/issues/50)) ([6cc7c88](https://github.com/huntridge-labs/argus/commit/6cc7c88701e8b32f77c0eafa8bbe43877c9d41bd))

### Dependencies

* **deps:** bump the github-actions-major group across 27 directories with 9 updates ([d868a7d](https://github.com/huntridge-labs/argus/commit/d868a7d5eda009159c0df72b961da3b590e48ec2))


### Continuous Integration

* **deps:** update dependabot configuration to support multiple directories for GitHub Actions ([91a89cb](https://github.com/huntridge-labs/argus/commit/91a89cb99c50cab0a7d7918da22f9f3c9b2a9b15))

## [0.6.1](https://github.com/huntridge-labs/argus/compare/0.6.0...0.6.1) (2026-03-16)

### Bug Fixes

* **docs:** run mike from repo root where .git exists ([cc4155d](https://github.com/huntridge-labs/argus/commit/cc4155d247f6876ced409f55907d64a214f4f3bf))

## [0.6.0](https://github.com/huntridge-labs/argus/compare/0.5.0...0.6.0) (2026-03-16)

### Features

* **ai-summary:** add AI-powered executive security summary action ([aa9e3da](https://github.com/huntridge-labs/argus/commit/aa9e3da641e90cb10ff6580421ae62db0d414139))

### Bug Fixes

* **ai-summary:** address PR review comments ([88321c4](https://github.com/huntridge-labs/argus/commit/88321c42a4ca964ee816d0472494ff596f19c293))
* **release:** add release-it-ignore inline marker for version ref checker ([0c31410](https://github.com/huntridge-labs/argus/commit/0c314106e991761add3b8e585f5b6da721743b44))

### Dependencies

* **deps:** bump @commitlint/cli from 20.4.3 to 20.5.0 ([#41](https://github.com/huntridge-labs/argus/issues/41)) ([fac7497](https://github.com/huntridge-labs/argus/commit/fac749714d6dca5d043dc1eab637d0c481fe40c1))
* **deps:** bump @commitlint/config-conventional from 20.4.3 to 20.5.0 ([#43](https://github.com/huntridge-labs/argus/issues/43)) ([960218b](https://github.com/huntridge-labs/argus/commit/960218bc0c681157fcbd034373db98d2282a6889))
* **deps:** bump @release-it/conventional-changelog ([#42](https://github.com/huntridge-labs/argus/issues/42)) ([64c744f](https://github.com/huntridge-labs/argus/commit/64c744fdf49dbbe63d53acb6d4c4c5acd4744715))
* **deps:** bump actions/download-artifact ([#44](https://github.com/huntridge-labs/argus/issues/44)) ([a9b99b3](https://github.com/huntridge-labs/argus/commit/a9b99b3b64121917384c6c8bc1b3383bffddbe8b))

### Maintenance

* **aicac:** disable TOON migration suggestions ([730744f](https://github.com/huntridge-labs/argus/commit/730744ffdaa4f665a9435042d2a735860ca6e96f))


### Documentation

* add auto-generated MkDocs documentation site ([74504f0](https://github.com/huntridge-labs/argus/commit/74504f0ff5d551ea1d48626e32b3454d378e80d5))
* add versioned docs with mike ([9d976ee](https://github.com/huntridge-labs/argus/commit/9d976ee13b441c354117e03d1d417bb59c25b49c))
* refactor docsite into modular package with dynamic config ([82dc79a](https://github.com/huntridge-labs/argus/commit/82dc79a02a01a77961a56857405150a45a73810c))

### Tests

* **docsite:** add comprehensive tests for docsite package ([715e9f7](https://github.com/huntridge-labs/argus/commit/715e9f7ea623a02eab5c3830d43812ff95a88d82))
* **docsite:** add tests for diagrams and pages modules ([02bf410](https://github.com/huntridge-labs/argus/commit/02bf4100accfef39f2eb7c8d29a77a33393f8778))

## [0.5.0](https://github.com/huntridge-labs/argus/compare/0.4.3...0.5.0) (2026-03-13)

### Features

* **bandit:** add bandit_config_file input for custom configuration ([1d17613](https://github.com/huntridge-labs/argus/commit/1d17613578217d8f63fbc5af444070751ce7d11e))
* **dependencies:** add OSV and dependency-review scanners ([77e6514](https://github.com/huntridge-labs/argus/commit/77e651469d19e254ecf0626eafe8f0e592651623))

### Bug Fixes

* **bandit:** add bandit_config_file passthrough to reusable workflows ([e0317db](https://github.com/huntridge-labs/argus/commit/e0317db7f5d19b7ff53b350d9042a1fd2239b76f))
* **ci:** add issues:write permission to AICaC workflow ([83d694a](https://github.com/huntridge-labs/argus/commit/83d694a4cb2602cafd7d94fb21afdd169d99bbaf))
* **clamav:** add path traversal protection to archive extraction ([45103de](https://github.com/huntridge-labs/argus/commit/45103def0aa8c68f1fb7c9a8f827516c04e2791a))
* **dependencies:** use collapsible details in summaries and add config_file input ([27ffade](https://github.com/huntridge-labs/argus/commit/27ffadeecf6a219868869c4dca69640698ec7e72))
* **osv:** add config_file to exclude vulnerable test fixtures ([e0242a7](https://github.com/huntridge-labs/argus/commit/e0242a706f1cd89b7638efa269a847296ae11204))
* **release-it:** skip release_output.txt in version ref checker ([f12076b](https://github.com/huntridge-labs/argus/commit/f12076beaed3e679caf91a82e1df7288f4a09cce))

### Maintenance

* **release-it:** add version reference coverage checker and consolidate config ([795c09a](https://github.com/huntridge-labs/argus/commit/795c09ae60d795ccc1ba82ec814dc0c41e1af0fc))
* **release-it:** use stdlib Path.glob for version ref coverage checker ([1b32408](https://github.com/huntridge-labs/argus/commit/1b32408d077cbb2352d273ac1cac0b65dde170cb))
* **reusable-security-hardening:** temp use of feature branch for e2e tests ([f5964ee](https://github.com/huntridge-labs/argus/commit/f5964ee423f1c40c53ed772279a9794bc57d8803))
* **scanner-bandit:** temp use feature branch for e2e tests ([2b1bf8f](https://github.com/huntridge-labs/argus/commit/2b1bf8f48c782c1053a55d31d752c4d8d22d2695))


### Styles

* **release-it:** fix shellcheck SC2005 in release-preview workflow ([b33ab55](https://github.com/huntridge-labs/argus/commit/b33ab5513c43b324238c92c57abd3663bc591bf1))

### Code Refactoring

* **scanner-osv:** use official google/osv-scanner-action Docker image ([eee381e](https://github.com/huntridge-labs/argus/commit/eee381e91b65496ca296e90617a764129ab73808))

### Tests

* **dependencies:** boost patch coverage to 98-99% for new scanners ([e7a8448](https://github.com/huntridge-labs/argus/commit/e7a8448c120139e9dd167028d54d26d90b0d42b0))
* **e2e:** add dependency scanner E2E jobs to test-actions.yml ([8a48688](https://github.com/huntridge-labs/argus/commit/8a486883031976a0e6c468656fd6d946f003c659))

## [0.4.3](https://github.com/huntridge-labs/argus/compare/0.4.2...0.4.3) (2026-03-11)

### Dependencies

* **deps:** bump eFAILution/AICaC from 0.1.1 to 0.3.0 ([#36](https://github.com/huntridge-labs/argus/issues/36)) ([b4542bc](https://github.com/huntridge-labs/argus/commit/b4542bc47e8a08ae4f883705cbcb21a6621de414))
* **deps:** bump the github-actions-major group with 3 updates ([a00113d](https://github.com/huntridge-labs/argus/commit/a00113dd2770ed127a7d407e93856ff96f4e38de))


## [0.4.2](https://github.com/huntridge-labs/argus/compare/0.4.1...0.4.2) (2026-03-05)

### Bug Fixes

* **ci:** add packages:read permission for nested reusable workflow jobs ([f4494d7](https://github.com/huntridge-labs/argus/commit/f4494d7313677728f87f90d6fdb2c947d1765c80))

### Tests

* **ci:** add reusable workflow PR testing ([c181cb8](https://github.com/huntridge-labs/argus/commit/c181cb8e2167f20a287d13a9c652780cc64c7baa)), closes [#15](https://github.com/huntridge-labs/argus/issues/15)

## [0.4.1](https://github.com/huntridge-labs/argus/compare/0.4.0...0.4.1) (2026-03-04)

### Bug Fixes

* **scanner-container:** detect and report scan failures instead of silent pass ([86fde1b](https://github.com/huntridge-labs/argus/commit/86fde1b6558fa35636ad3dbdbca2b9e68343bedd)), closes [#18](https://github.com/huntridge-labs/argus/issues/18)
* **scanner-container:** replace raw error dump with concise status and job log link ([7195a5a](https://github.com/huntridge-labs/argus/commit/7195a5ac94ed10969ff0b1e9d3aef4bb56b943d1)), closes [#18](https://github.com/huntridge-labs/argus/issues/18)
* **scanner-container:** use python json.dumps for marker files and add text-based fallback ([15afce0](https://github.com/huntridge-labs/argus/commit/15afce08b19d695bf8a96c9e697ab90c29c9de62))
* **security-summary:** include CodeQL language-suffixed summaries in PR comment ([4b36097](https://github.com/huntridge-labs/argus/commit/4b36097f10b9838754a91bbe7f45210e3981fdee)), closes [#15](https://github.com/huntridge-labs/argus/issues/15)
* **workflows:** resolve all shellcheck findings across CI workflows ([e61d47a](https://github.com/huntridge-labs/argus/commit/e61d47ad74e3515282c66caf75266232eac13a86))

### Code Refactoring

* **scanner-container:** simplify error detection and CVE collection ([6a3c18e](https://github.com/huntridge-labs/argus/commit/6a3c18ecf9c37908995e5e1ec0bc541458a4a1d4))

### Continuous Integration

* **workflows:** add linting for GitHub Actions workflows ([6249813](https://github.com/huntridge-labs/argus/commit/6249813f119892d48b00129fcbfd7f6b3db715b6))

## [0.4.0](https://github.com/huntridge-labs/argus/compare/0.3.0...0.4.0) (2026-02-26)

### Features

* **scn-detector:** expand FedRAMP Low profile for NIST SP 800-53 Rev 5 and FedRAMP 20X ([7e88f98](https://github.com/huntridge-labs/argus/commit/7e88f9876561d3abea8da95ac4d77c3fcfad1d77))

### Code Refactoring

* **deps:** remove Docker package ecosystem configuration from Dependabot ([d4023e9](https://github.com/huntridge-labs/argus/commit/d4023e9b8b1b52c896e4415dfc00045ad430c202))

## [0.3.0](https://github.com/huntridge-labs/argus/compare/0.2.2...0.3.0) (2026-02-24)

### Features

* **scn-detector:** Add FedRAMP Significant Change Notification detector ([#4](https://github.com/huntridge-labs/argus/issues/4)) ([d75451f](https://github.com/huntridge-labs/argus/commit/d75451fb40cb42424b8836cbcd9f493ffd7fb497))

### Dependencies

* **deps:** bump @commitlint/cli from 20.4.1 to 20.4.2 ([#12](https://github.com/huntridge-labs/argus/issues/12)) ([6cd8d81](https://github.com/huntridge-labs/argus/commit/6cd8d81ce621f2a7dfb334ceeecf8fba5616c30a))
* **deps:** bump @commitlint/config-conventional from 20.4.1 to 20.4.2 ([#13](https://github.com/huntridge-labs/argus/issues/13)) ([4c7a435](https://github.com/huntridge-labs/argus/commit/4c7a435b8f4219a530811f4fff20f4c478fb268d))


### Code Refactoring

* **schemas:** co-locate JSON schemas with their actions ([419ac12](https://github.com/huntridge-labs/argus/commit/419ac12cb06aff98e14064f1deae16878b924c19))

## [0.2.2](https://github.com/huntridge-labs/argus/compare/0.2.1...0.2.2) (2026-02-17)

### Bug Fixes

* **container-scan-from-config:** actions ref not being updated on new releases ([bb13006](https://github.com/huntridge-labs/argus/commit/bb1300633780e56031bd305b96ac09f089353de6))

## [0.2.1](https://github.com/huntridge-labs/argus/compare/0.2.0...0.2.1) (2026-02-17)

### Documentation

* add permissions reqs in docstrings and example configs ([9d49319](https://github.com/huntridge-labs/argus/commit/9d49319498398f6342e658c5a2c64b6b09223108))
* **readme:** update codecov token ([9efce2c](https://github.com/huntridge-labs/argus/commit/9efce2c71a4e98e3b217a5b24140243c4aa4b7ca))

### Code Refactoring

* migrate config-driven workflows to composite actions and rename to argus ([a32007d](https://github.com/huntridge-labs/argus/commit/a32007ddf224e8d8ac915e112889cd5115d828ce))

### Tests

* **test-actions:** update container images to use Anchore's Syft in workflows ([47084d1](https://github.com/huntridge-labs/argus/commit/47084d18365ff1857635eff578f209e17f2cc883))

## 0.2.0 (2026-02-17)

### Features

* introducing Argus ([b5f2fc7](https://github.com/huntridge-labs/argus/commit/b5f2fc767a192ca5195d8edefd714208d3fec21b))

### Dependencies

* **deps:** bump eFAILution/AICaC from 0.1.0 to 0.1.1 ([#2](https://github.com/huntridge-labs/argus/issues/2)) ([2fb9c05](https://github.com/huntridge-labs/argus/commit/2fb9c053fff10418ac6c9e3afa8ca5a59602535b))
* **deps:** bump the github-actions-major group with 5 updates ([a939b51](https://github.com/huntridge-labs/argus/commit/a939b51f1d26a241038e41c99470945867b628fc))


### Documentation

* update AICaC badge to reflect Comprehensive compliance ([79af287](https://github.com/huntridge-labs/argus/commit/79af28787fca12343cc00cea581a12cbab73a92b))
