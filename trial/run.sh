#!/usr/bin/env bash
set -uo pipefail
later=later_markings
activity=runtime::activity::tests
startup=runtime::startup::tests
feed=$later::the_feed_is_the_feeds_of_its_records_put_together
returned=$later::a_type_comes_back_with_its_markings
planned=$later::a_plan_names_the_fields_that_may_hold_marked_values
counted=$later::links_are_counted_only_in_a_history_that_is_proven_in_full
stated=$later::a_diagnosis_lists_the_markings_to_state_again
named=$later::a_marked_action_record_hides_only_its_name_from_those_it_is_closed_to
failed=$later::a_failed_read_of_an_action_record_is_not_remembered
charged=$activity::a_feed_is_charged_for_every_version_it_walks_and_opens_a_record_once
asked=$activity::answers::a_page_that_asks_once_about_a_record_is_the_page_that_asks_each_time
remembered=$activity::a_remembered_access_answer_gives_the_activity_of_asking_each_time
starts=$startup::an_installed_pack_starts_with_a_marking_wherever_it_is_stated
changed=$startup::an_installed_pack_starts_and_a_change_is_checked_in_full
suites=(-p norn-api --features native,datafusion --test suites)
lib=(-p norn-api --features native,datafusion --lib)
case $1 in
  a) target=("${suites[@]}") cases=("01 $feed" "02 $feed" "03 $feed") ;;
  b) target=("${suites[@]}") cases=("04 $returned" "05 $planned" "06 $counted" "07 $stated") ;;
  c) target=("${suites[@]}") cases=("08 $feed" "09 $named" "10 $failed") ;;
  d) target=("${lib[@]}") cases=("11 $charged" "12 $asked" "13 $remembered") ;;
  e) target=("${lib[@]}") cases=("14 $starts" "14 $changed" "15 $changed") ;;
  *) exit 2 ;;
esac
green=
case $2 in
  before)
    git diff --name-only HEAD~2 HEAD~1 >"$RUNNER_TEMP/files" || exit 1
    xargs git checkout HEAD~2 -- <"$RUNNER_TEMP/files" || exit 1
    git -c user.name=trial -c user.email=trial@localhost commit -qm "Trial: tests before" || exit 1
    git diff --quiet HEAD~3 HEAD -- crates || exit 1
    green=02
    ;;
  after) git diff --quiet HEAD~1 HEAD -- crates || exit 1 ;;
  *) exit 2 ;;
esac
log=$RUNNER_TEMP/log
tests() {
  timeout 60m cargo test --locked "${target[@]}" -- --exact "$1" >"$log" 2>&1
  code=$?
}
passed() { [[ $code == 0 ]] && grep -qE '^test result: ok\. 1 passed' "$log"; }
for law in $(printf '%s\n' "${cases[@]}" | cut -d' ' -f2 | sort -u); do
  tests "$law"
  if ! passed; then
    tail -n 200 "$log"
    echo "case 00: not green: $law"
    exit 1
  fi
  grep -E '^test ' "$log"
  echo "case 00: green: $law"
done
wrong=0
for entry in "${cases[@]}"; do
  read -r id law <<<"$entry"
  echo "::group::case $id"
  git apply --index "trial/case-$id.patch" || exit 1
  tests "$law"
  if [[ $code != 0 ]] && grep -qE '^test result: FAILED\. 0 passed; 1 failed' "$log"; then
    found=red
  elif passed; then
    found=green
  else
    found="stopped with exit $code"
  fi
  wanted=red
  [[ $id == "$green" ]] && wanted=green
  if [[ $found == "$wanted" ]]; then
    verdict="as-expected ($found): $law"
    sed -n '/^failures:/,$p' "$log" | cut -c1-3000 | head -n 300
  else
    verdict="NOT-AS-EXPECTED ($found): $law"
    wrong=1
    tail -n 200 "$log"
  fi
  git reset -q --hard HEAD
  echo "::endgroup::"
  echo "case $id $verdict" | tee -a "$RUNNER_TEMP/told"
done
echo "--- group $1, tests $2"
cat "$RUNNER_TEMP/told"
exit $wrong
