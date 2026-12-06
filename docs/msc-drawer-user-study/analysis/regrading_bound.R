# Bound on the tool-specific scoring of question 1 on S2 (see rubric.md): the raw answers show that, with ZAP, an
# answer that added the application path to the host of the IdP was graded wrong, whereas with MSC Drawer it was
# accepted. This script recodes question 1 on S2 in the way most favourable to ZAP: every answer given with ZAP is
# counted as correct. Same model as analysis.R.
# Run from this folder:  Rscript analysis/regrading_bound.R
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
  cat(sprintf("%-58s n=%3d/%3d  acc MSC %.1f%%  ZAP %.1f%%  OR %.2f [%.2f, %.2f]  p=%.4f  singular=%s\n",
              name, n["MSCDrawer"], n["ZAP"], 100 * acc["MSCDrawer"], 100 * acc["ZAP"],
              exp(co[1]), exp(co[1] - 1.96 * co[2]), exp(co[1] + 1.96 * co[2]), co[4], isSingular(m)))
}
b <- obs; i <- b$question == 1 & b$system == "S2" & b$tool == "ZAP"
cat(sprintf("Answers to question 1 on S2 with ZAP recoded from wrong to correct: %d of %d\n", sum(b$correct[i] == 0), sum(i)))
b$correct[i] <- 1
row("All questions (main model)", obs)
row("Question 1 on S2: all ZAP answers correct", b)
row("Same, without question 3", subset(b, question != 3))
q14 <- subset(b, question <= 4); row("Same, questions 1-4 only", q14)
