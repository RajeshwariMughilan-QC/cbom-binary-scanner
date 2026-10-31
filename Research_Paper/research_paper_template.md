# Research Paper Template 

Use this template as the structure and quality bar for writing a full research paper. Fill every section from the project source code, design notes and experimental results. Follow the guidance under each heading. Do not copy the guidance text into the paper.

---

## Global Writing Rules

- Build the paper around ONE central, falsifiable claim (the key insight). Every section should support it.
- Present the work as a research contribution, not a tool report or feature list.
- Describe the method by its principles, abstractions and reasoning. Do not dump implementation details, internal module names, thresholds, rule sets, model weights, datasets or proprietary heuristics.
- Back every claim with evidence: a citation, a formal argument or an experiment.
- Benchmarking against existing tools is only ONE part of the evaluation, never the whole paper.
- Use precise, formal, impersonal academic language. Use "we" for the authors.
- Do not use em dashes. Use commas, colons, parentheses or separate sentences.
- Avoid filler phrases and marketing words ("revolutionary", "cutting-edge", "seamless").
- Define every acronym on first use.
- Number all figures, tables, equations and algorithms, and refer to each one in the text.

---

## Title

- Specific and informative, 10 to 15 words.
- Preferred pattern: `<SystemName>: <What it does> via <Key Idea>` or a phrase stating the core insight.

## Authors and Affiliations

- Names, institutions, emails, and the corresponding author.

## Abstract (150 to 250 words, one paragraph)

Exactly five moves, in this order:
1. Context: the problem and why it matters now.
2. Gap: why existing approaches fail (one or two concrete reasons).
3. Insight and approach: the key idea in one sentence, then what was built.
4. Evaluation: what it was tested on and how.
5. Results and impact: two or three headline quantitative results and the broader implication.

## Keywords

- 4 to 6 terms.

---

## 1. Introduction (1.5 to 2 pages)

1. **Motivation:** the real-world problem, its scale and its consequences. Cite statistics, standards, incidents or regulations.
2. **Problem statement:** what exactly is hard, stated precisely.
3. **Limitations of prior work:** group the existing approaches into two or three categories and give the fundamental reason each one fails. Say why it fails, not only that it fails.
4. **Key insight:** one or two sentences giving the novel observation the work rests on. This is the most important paragraph in the paper.
5. **Approach overview:** how the insight turns into a system or method (one paragraph, high level).
6. **Results preview:** the headline numbers.
7. **Contributions:** a numbered list of 3 to 5 items. Each must be concrete and testable, for example:
   - A new formulation or problem definition.
   - A novel technique or algorithm.
   - A system or implementation.
   - A new dataset or benchmark (if released).
   - An empirical study or new findings.
8. **Paper organization:** one sentence per remaining section (optional).

## 2. Background and Preliminaries

- Only the concepts a reader needs to follow the paper.
- Formal definitions, notation and terminology used later.
- A notation table if the notation is heavy.

## 3. Problem Formulation and Threat / System Model

- Formal definition of the task: inputs, outputs and the objective.
- Assumptions: what is in scope and what is explicitly out of scope.
- Threat or adversary model (for security papers): attacker capabilities and goals.
- Design goals or requirements (e.g. G1 accuracy, G2 robustness, G3 scalability, G4 explainability). Later sections should refer back to these.

## 4. Motivating Example or Preliminary Study

- A concrete worked example showing where current approaches break, and/or
- A small empirical measurement study with its own findings that justifies the design.
- End with "Observations" or "Insights" (O1, O2, ...) that directly drive the design choices.

## 5. Design / Methodology (the core, 3 to 4 pages)

- **Overview figure:** an architecture or pipeline diagram with stages named by their role.
- **Overview paragraph:** walk through the figure from start to end.
- **One subsection per component.** For each one:
  - What problem this component solves (link it to a design goal or observation).
  - The technique, explained conceptually and formally (equations, definitions, pseudocode in an Algorithm box).
  - Why this design was chosen over obvious alternatives.
  - Challenges faced and how they were resolved.
- **Novelty emphasis:** state clearly which parts are new and which are standard.
- **Theoretical properties (if applicable):** complexity, correctness arguments, guarantees or bounds.
- **IP protection rule:** describe the class of technique and the reasoning behind it, not the exact configuration, rule databases, thresholds, trained artifacts or proprietary data.

## 6. Implementation (0.5 page)

- Languages, frameworks, size (lines of code), supported platforms and external tools used.
- Engineering challenges worth noting.
- Keep it brief and do not reveal proprietary internals.

## 7. Evaluation (3 to 4 pages)

### 7.1 Research Questions
State them up front and structure the section around them, for example:
- **RQ1 Effectiveness:** how accurate is the approach?
- **RQ2 Robustness:** how does it behave under variation, noise or adversarial conditions?
- **RQ3 Generalization:** does it work on unseen data, settings or domains?
- **RQ4 Comparison:** how does it compare with state-of-the-art baselines?
- **RQ5 Ablation:** how much does each component contribute?
- **RQ6 Efficiency / Scalability:** runtime, memory and behaviour on large inputs.
- **RQ7 Real-world applicability:** what does it find in practice?

### 7.2 Experimental Setup
- Datasets and benchmarks: sources, size, how ground truth was built, and train/test separation.
- Baselines: which ones, why they were chosen, and how they were configured fairly.
- Metrics: define each one (precision, recall, F1, accuracy, FPR, runtime, etc.) and justify the choice.
- Environment: hardware, OS, versions.

### 7.3 Results (one subsection per RQ)
For each RQ:
- The question.
- A table or figure with the results.
- An explanation of the result and why it happens, not just the numbers.
- A bold one-line takeaway answering the RQ.

### 7.4 Ablation Study
- Remove or replace each key component and measure the effect. This is the evidence that the novelty matters.

### 7.5 Case Study / Real-World Deployment
- Apply the approach to real systems or data and report concrete findings.

### 7.6 Error Analysis
- Categorize the false positives and false negatives, show representative examples and explain the root causes.

## 8. Discussion

- Implications of the results for researchers and practitioners.
- Limitations, stated honestly: what fails and why.
- Threats to validity: internal, external and construct validity.
- Possible evasion or adversarial adaptation (for security papers).
- Ethical considerations and responsible disclosure, if applicable.

## 9. Related Work (1 to 1.5 pages)

- Organize by theme or approach, not paper by paper.
- For each group: summarize it, then state precisely how this work differs or improves on it.
- Cover both classic foundational work and the most recent work (last 2 to 3 years).
- Optionally include a comparison table of capabilities (rows: prior works, columns: properties).

## 10. Future Work

- Two to four concrete, credible extensions.

## 11. Conclusion (1 paragraph)

- Restate the problem, the key insight, the main results and the impact. No new information.

## Availability / Artifact Statement

- What is released (dataset, benchmark, partial code, results) and where. What is withheld, with a short reason if needed.

## Acknowledgments

- Funding, organizations and people who helped.

## References

- 40 to 60 references for a full conference paper.
- Prefer peer-reviewed venues and authoritative standards documents.
- Use one consistent style (IEEE or ACM).

## Appendix (optional)

- Extra proofs, full tables, hyperparameters, dataset details and further examples.

---

## Required Figures and Tables (minimum)

1. Motivating example or problem illustration figure.
2. System architecture / pipeline overview figure.
3. Algorithm box(es) for the core technique.
4. Dataset statistics table.
5. Main results table with baseline comparison.
6. Ablation table.
7. Robustness or generalization plot.
8. Performance / scalability plot.
9. Related work capability comparison table (optional but recommended).

---

## Pre-Submission Quality Checklist

- [ ] Can the key insight be stated in one sentence?
- [ ] Is each contribution specific and supported by a section or experiment?
- [ ] Does every design choice link back to a goal or observation?
- [ ] Are there results beyond baseline comparison (robustness, generalization, ablation, case study)?
- [ ] Are the baselines configured fairly and is the setup reproducible?
- [ ] Are limitations and threats to validity discussed honestly?
- [ ] Does related work clearly position the novelty?
- [ ] Is proprietary information (exact rules, thresholds, weights, internal names, private data) kept out?
- [ ] Are all figures and tables referenced and readable in grayscale?
- [ ] Do the abstract, introduction and conclusion all tell the same story with the same numbers?
- [ ] Are there no em dashes, filler phrases or marketing language?

---

## Target Length

- Conference (IEEE/ACM double column): 12 to 13 pages excluding references and appendix.
- Journal: 20 to 35 pages single column.
