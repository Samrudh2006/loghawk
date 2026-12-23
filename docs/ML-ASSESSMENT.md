# Two model integrations, evaluated and not shipped

The ask was to put GluonTS into this engine and AutoGluon into PhishScope, each landed
only with a measured improvement. Neither is shipped. This page is the measurement, so
the decision can be argued with rather than taken on trust.

## AutoGluon against the HDFS baseline: measured, no gain

`scripts/measure_automl_hdfs.py` fits AutoGluon Tabular on the same HDFS split the
published number uses, with two feature sets, and prints both results:

```text
blocks 7940, train normal 4615, test 1561 (69 anomalous)
template baseline: precision 1.0000 recall 0.4928 f1 0.6602
autogluon (with signals): cut 0.3 precision 1.0000 recall 0.4928 f1 0.6602 (tp 34 fp 0 fn 35) in 3.0s
autogluon (without signals): cut 0.3 precision 1.0000 recall 0.4928 f1 0.6602 (tp 34 fp 0 fn 35) in 3.0s
```

AutoGluon reaches the baseline exactly - same true positives, same 35 missed blocks -
both with the baseline's own signals and without them. The second row is the one that
matters: a template-count vector alone lands on the same 34 blocks, which says the 35
that are missed are not distinguishable in this feature space at all. The ceiling is the
features, not the model, and a better model does not move a ceiling.

**What limits this measurement.** Five models trained: four tree ensembles and a weighted
ensemble. LightGBM and CatBoost were skipped in this sandbox (one CPU, no torch), and
those are the two that usually gain most from a tabular AutoML run. So the honest claim
is narrow: *on the models that could be trained here*, AutoGluon does not beat the
threshold rule. A run on a multi-core machine with LightGBM and CatBoost available is
worth doing before anyone concludes that no AutoML model ever will.

**Not shipped** as `loghawk[automl]`: it would add a 650 MB dependency tree to a package
whose engine has none, to reproduce a number this engine already reaches with a
percentile.

## GluonTS: the wrong shape for the tasks here

GluonTS is a forecasting library: it models a numeric time series and predicts its next
values. The labelled tasks in this repository are not forecasting. The HDFS suite
classifies a *block* from its sequence of message templates, the web suite classifies a
*request* from its fields, and the ATT&CK suites classify *captures*. None of them is
"what will the next value of this series be", which is what GluonTS answers.

It installs cleanly (six packages, no torch in the base install), and it would be
straightforward to bolt on: forecast the per-minute event volume and flag a deviation.
That is a real detector shape, and it is also one this repository does not have a
labelled series for - there is no public corpus in `datasets/` with per-minute volume and
per-minute ground truth, so the integration could not be measured, only demonstrated. A
feature that cannot be measured against a floor is exactly the kind this project has
turned down before.

**What would change the answer:** a labelled volume series (a capture with per-minute
counts and a known attack window). With that, GluonTS becomes measurable and the
threshold fallback stays as the comparison, which is what the ask wanted in the first
place.

## The rule this page is following

Both of these were asked for by name. Neither is here, because neither has a measured
improvement, and shipping them would have put a dependency tree and a model in front of
a number that did not move. The threshold rule stays, and the measurements above are how
to check that decision rather than take it.
