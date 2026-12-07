![Laravel Rust LGPD RIPD](banners/laravel-rust-lgpd-ripd.png)

# Laravel Rust LGPD RIPD

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-rust-lgpd-ripd?style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-lgpd-ripd/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-rust-lgpd-ripd/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-lgpd-ripd/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-rust-lgpd-ripd?style=flat-square)](LICENSE.md)

LGPD data protection impact assessments (Relatório de Impacto à Proteção de Dados, art. 38) for [Laravel for Rust](https://laravel.com/rust): describe a processing activity's necessity, score its risks (likelihood x impact, 1 to 3, with LINDDUN threats) before and after the measures, record the DPO opinion, approve it and review it periodically. `candidates()` lists the processing activities of [laravel-rust-lgpd-records](https://github.com/jeffersongoncalves/laravel-rust-lgpd-records) that the ANPD is likely to ask one for: sensitive data (art. 38) or legitimate interest (art. 10, § 3).

Rust port of [jeffersongoncalves/laravel-lgpd-ripd](https://github.com/jeffersongoncalves/laravel-lgpd-ripd).

> Laravel for Rust is in beta (0.x). This crate follows it and may break with it until 1.0.
>
> This crate gives you tooling. It does not make you compliant on its own.

## Installation

```toml
[dependencies]
laravel-rust-lgpd = { git = "https://github.com/jeffersongoncalves/laravel-rust-lgpd" }
laravel-rust-lgpd-records = { git = "https://github.com/jeffersongoncalves/laravel-rust-lgpd-records" }
laravel-rust-lgpd-ripd = { git = "https://github.com/jeffersongoncalves/laravel-rust-lgpd-ripd" }
```

```rust
providers.add(LgpdRecordsServiceProvider);
providers.add(laravel_rust_lgpd_ripd::LgpdRipdServiceProvider); // migration + lgpd:ripd
```

| Env | Default | |
|---|---|---|
| `LGPD_RIPD_REVIEW_EVERY` | `1 year` | Next review after approval (any span: `6 months`, `P1Y`) |

## Usage

```rust
use laravel_rust_lgpd_ripd::{self as ripd, Content, Risk, Threat};

let content = Content {
    title: "Patient records".into(),
    processing_activity_id: Some(care.id),
    necessity: Some("Required to treat patients".into()),
    risks: vec![
        Risk::new("Leak of diagnoses", 2, 3)                 // high
            .threat(Threat::DataDisclosure)
            .mitigated("Encryption at rest", 1, 3),          // residual: medium
    ],
    ..Content::default()
};
let mut assessment = ripd::draft(content.clone()).await?;
ripd::approve(&mut assessment, "DPO").await?;              // next_review_at = now + review_every

assessment.highest_risk(true)?;                            // Some(RiskLevel::Medium)
ripd::revise(&mut assessment, content).await?;             // any change sends it back to draft
ripd::due_for_review().await?;
ripd::candidates().await?;                                 // activities that need one, with the reasons
ripd::export(&assessment).await?;                          // JSON, each risk with level and residual_level
```

Levels: likelihood x impact of 6 or more is high, 3 or more medium, else low.

```bash
your-app lgpd:ripd          # assessments, then the activities still missing one
your-app lgpd:ripd --json
```

## Errors

Every function returns `laravel::Result`: a likelihood or impact outside 1..=3 and approving without any risk are errors. Differences from the PHP package: content changes go through `revise` (no model `updating` hook); it always resets the approval.

## Testing

```bash
cargo test
```

On Windows, run the database tests in Docker (`rust:1`); SQLite paths on `D:\` trip the test database.

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
