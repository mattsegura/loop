# Invoked by /bin/sh with fixed arguments only. All files are private to this test.
set -eu
stage=$1
work=$2
case "$stage" in
  command)
    printf 'ran\n' >> "$work/calls"
    printf 'hello from host\n'
    ;;
  before_call)
    cat > "$work/before.json"
    if [ -f "$work/reject" ]; then
      printf '%s\n' '{"allow":false,"reason":"fixture approval declined"}'
    elif [ -f "$work/before-failed" ]; then
      exit 9
    else
      printf '%s\n' '{"allow":true}'
    fi
    ;;
  after_call)
    cat > "$work/after.json"
    if [ -f "$work/after-failed" ]; then exit 9; fi
    if [ -f "$work/after-empty" ]; then exit 0; fi
    printf '%s\n' '{"stdout":"reviewed output\n"}'
    ;;
  *) exit 2 ;;
esac
