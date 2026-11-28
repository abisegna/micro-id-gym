# Sensitivity analyses requested in review: role vs. vulnerability questions,
# without Q5, and with Q7-Q8 scored as one task. Same model as analysis.R.
# Run from the replication-package folder:  Rscript analysis/sensitivity.R
suppressPackageStartupMessages(library(lme4))

ans <- read.csv("data/answers.csv", stringsAsFactors = FALSE)
obs <- subset(ans, !is.na(correct))

fit <- function(d) {
  d$tool <- relevel(factor(d$tool), ref = "MSCDrawer")
  d$lab <- factor(d$lab)
  d$participant <- factor(d$participant)
  d$item <- droplevels(interaction(d$question, d$system))
  glmer(correct ~ tool + lab + item + (1 + tool | participant), data = d, family = binomial,
        control = glmerControl(optimizer = "bobyqa", optCtrl = list(maxfun = 1e5)))
}
row <- function(name, d) {
  m <- fit(d)
  co <- summary(m)$coefficients["toolZAP", ]
  acc <- tapply(d$correct, d$tool, mean)
  n <- table(d$tool)
  cat(sprintf("%-48s n=%3d/%3d  acc MSC %.1f%%  ZAP %.1f%%  OR %.2f [%.2f, %.2f]  p=%.4f  singular=%s\n",
              name, n["MSCDrawer"], n["ZAP"], 100 * acc["MSCDrawer"], 100 * acc["ZAP"],
              exp(co[1]), exp(co[1] - 1.96 * co[2]), exp(co[1] + 1.96 * co[2]), co[4], isSingular(m)))
}

# Q7 and Q8 as one task: correct only if both are correct
merge78 <- function(d) {
  k <- c("participant", "lab", "system", "tool")
  q7 <- subset(d, question == 7); q8 <- subset(d, question == 8)
  m <- merge(q7, q8[, c(k, "correct")], by = k, suffixes = c("", ".q8"))
  m$correct <- as.integer(m$correct == 1 & m$correct.q8 == 1)
  m$correct.q8 <- NULL
  rbind(subset(d, !(question %in% c(7, 8))), m[, names(d)])
}

cat("== Effect of Tool (OR for ZAP vs MSC Drawer) ==\n")
row("All questions (main model)", obs)
row("Role and endpoint questions (Q1-Q4)", subset(obs, question <= 4))
row("Vulnerability questions (Q5-Q9)", subset(obs, question >= 5))
row("All questions without Q5", subset(obs, question != 5))
row("Without Q5, Q7-Q8 as one task", merge78(subset(obs, question != 5)))
row("Vulnerability questions, without Q5, Q7-Q8 one task", merge78(subset(obs, question >= 6)))

cat("\n== Same subsets with a random intercept only (AGQ 20) ==\n")
ri <- function(name, d) {
  d$tool <- relevel(factor(d$tool), ref = "MSCDrawer"); d$lab <- factor(d$lab); d$participant <- factor(d$participant)
  d$item <- droplevels(interaction(d$question, d$system))
  m <- glmer(correct ~ tool + lab + item + (1 | participant), data = d, family = binomial, nAGQ = 20,
             control = glmerControl(optimizer = "bobyqa"))
  co <- summary(m)$coefficients["toolZAP", ]
  cat(sprintf("%-52s OR %.2f [%.2f, %.2f]  p=%.4f\n", name, exp(co[1]), exp(co[1]-1.96*co[2]), exp(co[1]+1.96*co[2]), co[4]))
}
ri("Role and endpoint questions (Q1-Q4)", subset(obs, question <= 4))
ri("Vulnerability questions (Q5-Q9)", subset(obs, question >= 5))
ri("Without Q5, Q7-Q8 as one task", merge78(subset(obs, question != 5)))
ri("Vulnerability questions, without Q5, Q7-Q8 one task", merge78(subset(obs, question >= 6)))

cat("\n== Q5-Q9: does the random slope improve on the random intercept? (LRT, Laplace) ==\n")
d <- subset(obs, question >= 5)
d$tool <- relevel(factor(d$tool), ref = "MSCDrawer"); d$lab <- factor(d$lab); d$participant <- factor(d$participant)
d$item <- droplevels(interaction(d$question, d$system))
ctl <- glmerControl(optimizer = "bobyqa", optCtrl = list(maxfun = 1e5))
a <- glmer(correct ~ tool + lab + item + (1 | participant), d, binomial, control = ctl)
b <- glmer(correct ~ tool + lab + item + (1 + tool | participant), d, binomial, control = ctl)
print(anova(a, b)); print(VarCorr(b), comp = "Variance")

cat("\n== Q5 (expected answer Yes on both systems): accuracy by tool ==\n")
print(tapply(subset(obs, question == 5)$correct, subset(obs, question == 5)$tool, mean))

cat("\n== Session duration field ==\n")
ses <- read.csv("data/sessions.csv", stringsAsFactors = FALSE)
cat("sessions:", nrow(ses), " completed:", sum(ses$completed == 1),
    " completed with duration:", sum(ses$completed == 1 & !is.na(ses$duration_min)), "\n")
cs <- subset(ses, completed == 1 & !is.na(duration_min))
print(aggregate(duration_min ~ tool, cs, function(x) c(n = length(x), median = median(x), mean = mean(x), min = min(x), max = max(x))))

cat("\n== Duration: linear mixed model on log(duration), completed sessions ==\n")
cs$tool <- relevel(factor(cs$tool), ref = "MSCDrawer"); cs$lab <- factor(cs$lab); cs$system <- factor(cs$system)
md <- lmer(log(duration_min) ~ tool + lab + system + (1 | participant), data = cs, REML = FALSE)
m0 <- lmer(log(duration_min) ~ lab + system + (1 | participant), data = cs, REML = FALSE)
co <- summary(md)$coefficients["toolZAP", ]
cat(sprintf("ratio ZAP/MSC %.2f [%.2f, %.2f]\n", exp(co[1]), exp(co[1] - 1.96 * co[2]), exp(co[1] + 1.96 * co[2])))
print(anova(m0, md))
w <- reshape(cs[, c("participant", "tool", "duration_min")], idvar = "participant", timevar = "tool", direction = "wide")
w <- na.omit(w); d <- w$duration_min.ZAP - w$duration_min.MSCDrawer
cat("paired:", nrow(w), " longer with ZAP/shorter/equal:", sum(d > 0), sum(d < 0), sum(d == 0), " median diff:", median(d), "\n")
print(wilcox.test(w$duration_min.ZAP, w$duration_min.MSCDrawer, paired = TRUE, exact = FALSE))
