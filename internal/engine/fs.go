package engine

import "os"

func dirCheck(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.IsDir()
}
