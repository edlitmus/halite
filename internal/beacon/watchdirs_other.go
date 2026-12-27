//go:build !windows

package beacon

import "errors"

// openDirWatch is never reached outside a test: the module names its
// platform, and the engine refuses it anywhere else.
var openDirWatch dirOpener = func(watchedDir, *dirFeed) (dirWatch, error) {
	return nil, errors.New("ReadDirectoryChangesW is a Windows call")
}
