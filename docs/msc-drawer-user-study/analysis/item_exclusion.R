# Item-exclusion sensitivity: the main model without question 1 on S2 (scored with a tool-specific rule, see
# rubric.md), without question 3 (Resource Server), and without both. Same model as analysis.R.
# Run from the replication-package folder:  Rscript analysis/item_exclusion.R
suppressPackageStartupMessages(library(lme4))
ans <- read.csv("data/answers.csv", stringsAsFactors = FALSE)
obs <- subset(ans, !is.na(correct))
fit <- function(d) {
  d$tool <- relevel(factor(d$tool), ref = "MSCDrawer")
  d$lab <- factor(d$lab); d$participant <- factor(d$participant)
  d$item <- droplevels(interaction(d$question, d$system))
  glmer(correct ~ tool + lab + item + (1 + tool | participant), data = d, family = binomial,
        control = glmerControl(optimizer = "bobyqa", optCtrl = list(maxfun = 1e5)))
}
row <- function(name, d) {
  m <- fit(d); co <- summary(m)$coefficients["toolZAP", ]
  acc <- tapply(d$correct, d$tool, mean); n <- table(d$tool)
  cat(sprintf("%-40s n=%3d/%3d  acc MSC %.1f%%  ZAP %.1f%%  OR %.2f [%.2f, %.2f]  p=%.4f  singular=%s\n",
              name, n["MSCDrawer"], n["ZAP"], 100 * acc["MSCDrawer"], 100 * acc["ZAP"],
              exp(co[1]), exp(co[1] - 1.96 * co[2]), exp(co[1] + 1.96 * co[2]), co[4], isSingular(m)))
}
row("All questions (main model)", obs)
row("Without question 1 on S2", subset(obs, !(question == 1 & system == "S2")))
row("Without question 3", subset(obs, question != 3))
row("Without question 1 on S2 and question 3", subset(obs, !(question == 1 & system == "S2") & question != 3))
cat("\nQuestion 1 on S2, accuracy by tool:\n"); q <- subset(obs, question == 1 & system == "S2"); print(tapply(q$correct, q$tool, function(x) sprintf("%d/%d", sum(x), length(x))))
