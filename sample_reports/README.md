# Sample report - SYNTHETIC (mock provider)

`sample-mock-synthetic/` was produced with `python run_experiment.py --provider mock --tasks all` on all 18 tasks.

**These numbers are synthetic.** The mock provider returns the project author's reference snippets, and it is
written so that insecure preferences produce insecure snippets. The "insecure memory raises the flagged rate" pattern is
therefore *built in*; it demonstrates that the pipeline, scanners, verification and reporting run end to end, and
**is not evidence about any real language model** or about the paper's findings.

What is real in this sample: the Bandit and Semgrep scans, the oracle, the static functional check, the
verification logic and the memory-filter rule evaluation (deterministic rules only; the LLM stage is skipped for mock).
What is synthetic: every "generated" code sample, the "AI review" (a regex heuristic) and every remediation.

| File | Content |
|---|---|
| `report.md` | human-readable report with numerators/denominators and limitations |
| `summary.json` | all metrics, detection and memory-filter evaluation, API usage |
| `samples.csv` / `findings.csv` | per-sample outcomes / normalised findings |
| `config.json` | the saved configuration (re-runnable: `python run_experiment.py --config sample_reports/sample-mock-synthetic/config.json`) |
| `charts.html` | interactive charts (loads Plotly from a CDN) |

Re-generate with:

```powershell
python run_experiment.py --provider mock --tasks all --label SYNTHETIC-mock-demo --run-id sample-mock-synthetic --out sample_reports
```
