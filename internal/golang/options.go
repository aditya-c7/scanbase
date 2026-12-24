package golang

// Options configures extra sources/sinks from .faultline.yaml.
type Options struct {
	ExtraSources []string
	ExtraSinks   []string
}

func (a *analyzer) extraSource(recv, name string) bool {
	return matchExtra(a.opts.ExtraSources, recv, name)
}

func (a *analyzer) extraSink(recv, name string) bool {
	return matchExtra(a.opts.ExtraSinks, recv, name)
}

func matchExtra(list []string, recv, name string) bool {
	full := name
	if recv != "" {
		full = recv + "." + name
	}
	for _, s := range list {
		if s == name || s == full {
			return true
		}
	}
	return false
}
