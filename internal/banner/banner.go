package banner

import "fmt"

const Version = "0.1.0"

func Text() string {
	return fmt.Sprintf("smblick %s\n"+
		"  ┌─┐┌─┐┌─┐┬ ┬┌─┐┌┐┌\n"+
		"  │  ├─┤│  │ │├─┤│││  SMB2 null session and share enumerator\n"+
		"  └─┘┴ ┴└─┘└─┘┴ ┴┘└┘\n", Version)
}

func Line() string {
	return fmt.Sprintf("smblick %s", Version)
}
