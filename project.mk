.PHONY: real

test: $(if $(and $(CI),$(filter Linux,$(shell uname))),real)

real: build
	tests/real/run.sh $(IMAGE)
