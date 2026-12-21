// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package javaagent

import (
	"debug/elf"
	"errors"
	"fmt"
	"os"
	"runtime"

	telf "github.com/cilium/tetragon/pkg/elf"
)

// These are exact native binary identities, not a Java-version allowlist for
// class trust. An unsupported JDK receives no positive source proof. Source
// and parser layouts still need their own verified profile before arming.
type nativeJDKBinaryProfile struct {
	jvmBuildID, javaBuildID, zipBuildID, imageBuildID string
	layout                                            nativeJDKLayout
	jvmDefine, jvmArrayCopy                           string
	jniSetBytes, jniGetBytes                          string
	jniGetCritical                                    string
	jniReleaseCritical                                string
	javaRead, fisRead, classDefine                    string
	zipInflate                                        string
	imageResource, imageRead                          string
	imageLoad, imageOpen                              string
	factory, parser, dictionary, dictionaryAdd        string
}

// Exact 72-byte ABI of jnative_layouts. Each profile's values must be
// checked against matching JDK debug symbols and staged only with its exact
// libjvm BuildID.
type nativeJDKLayout struct {
	Version, ParserStream, ParserLoader, ParserHidden uint32
	StreamStart, StreamEnd, KlassCLD, KlassConstants  uint32
	CPHolder, CLDLoader, OopHandleObject              uint32
	ImageFD, ImageIndexSize, ImageFileSize            uint32
	LocationAttributes                                uint32
	AttrOffset, AttrCompressed, AttrUncompressed      uint32
}

var nativeJDKBinaryProfiles = []nativeJDKBinaryProfile{{
	jvmBuildID:   "8d217a4fe8721d49440d429aa6fab2e19c0c75b9",
	javaBuildID:  "c75d915e9a4b01ac8a4759d7c92ab57cb069818c",
	zipBuildID:   "46f49e7ca28c3b85483b200835f458b177d54526",
	imageBuildID: "ec0414a740b65c965b4c8287ced1317041d09358",
	layout: nativeJDKLayout{
		Version: 1, ParserStream: 0, ParserLoader: 16,
		ParserHidden: 24, StreamStart: 8, StreamEnd: 16,
		KlassCLD: 152, KlassConstants: 224, CPHolder: 24,
		CLDLoader: 8, OopHandleObject: 0,
		ImageFD: 12, ImageIndexSize: 64, ImageFileSize: 24,
		LocationAttributes: 0, AttrOffset: 5,
		AttrCompressed: 6, AttrUncompressed: 7,
	},
	jvmDefine:          "JVM_DefineClassWithSource",
	jvmArrayCopy:       "JVM_ArrayCopy",
	jniSetBytes:        "jni_SetByteArrayRegion",
	jniGetBytes:        "jni_GetByteArrayRegion",
	jniGetCritical:     "jni_GetPrimitiveArrayCritical",
	jniReleaseCritical: "jni_ReleasePrimitiveArrayCritical",
	javaRead:           "Java_java_io_RandomAccessFile_readBytes0",
	fisRead:            "Java_java_io_FileInputStream_readBytes",
	classDefine:        "Java_java_lang_ClassLoader_defineClass1",
	zipInflate:         "Java_java_util_zip_Inflater_inflateBytesBytes",
	imageResource:      "JIMAGE_GetResource",
	imageRead:          "_ZNK15ImageFileReader12get_resourceER13ImageLocationPh",
	imageLoad:          "_ZN11ClassLoader10load_classEP6SymbolbP10JavaThread",
	imageOpen:          "_ZN19ClassPathImageEntry22open_stream_for_loaderEP10JavaThreadPKcP15ClassLoaderData",
	factory:            "_ZN12KlassFactory18create_from_streamEP15ClassFileStreamP6SymbolP15ClassLoaderDataRK13ClassLoadInfoP10JavaThread",
	parser:             "_ZN15ClassFileParser21create_instance_klassEbRK17ClassInstanceInfoP10JavaThread",
	dictionary:         "_ZN16SystemDictionary17update_dictionaryEP10JavaThreadP13InstanceKlassP15ClassLoaderData",
	dictionaryAdd:      "_ZN10Dictionary9add_klassEP10JavaThreadP6SymbolP13InstanceKlass",
}, {
	// Ubuntu OpenJDK 21.0.13.1+2-1~24.04.1 arm64. Layout fields were
	// checked against the matching openjdk-21-dbg DWARF ELF. Keep this
	// identity exact: another package revision needs its own review.
	jvmBuildID:   "1d43f280b214c5577d846f51af5d20f9c7b097de",
	javaBuildID:  "d656e6f006e2d13dcf917a14bce4381da55f767d",
	zipBuildID:   "429d11ce0e59ff58711aa66d36e4a28e4d73bdbc",
	imageBuildID: "35c69f49950144882355a9fadfe1b69a93052355",
	layout: nativeJDKLayout{
		Version: 1, ParserStream: 0, ParserLoader: 16,
		ParserHidden: 24, StreamStart: 8, StreamEnd: 16,
		KlassCLD: 152, KlassConstants: 224, CPHolder: 24,
		CLDLoader: 8, OopHandleObject: 0,
		ImageFD: 12, ImageIndexSize: 64, ImageFileSize: 24,
		LocationAttributes: 0, AttrOffset: 5,
		AttrCompressed: 6, AttrUncompressed: 7,
	},
	jvmDefine:          "JVM_DefineClassWithSource",
	jvmArrayCopy:       "JVM_ArrayCopy",
	jniSetBytes:        "jni_SetByteArrayRegion",
	jniGetBytes:        "jni_GetByteArrayRegion",
	jniGetCritical:     "jni_GetPrimitiveArrayCritical",
	jniReleaseCritical: "jni_ReleasePrimitiveArrayCritical",
	javaRead:           "Java_java_io_RandomAccessFile_readBytes0",
	fisRead:            "Java_java_io_FileInputStream_readBytes",
	classDefine:        "Java_java_lang_ClassLoader_defineClass1",
	zipInflate:         "Java_java_util_zip_Inflater_inflateBytesBytes",
	imageResource:      "JIMAGE_GetResource",
	imageRead:          "_ZNK15ImageFileReader12get_resourceER13ImageLocationPh",
	imageLoad:          "_ZN11ClassLoader10load_classEP6SymbolbP10JavaThread",
	imageOpen:          "_ZN19ClassPathImageEntry22open_stream_for_loaderEP10JavaThreadPKcP15ClassLoaderData",
	factory:            "_ZN12KlassFactory18create_from_streamEP15ClassFileStreamP6SymbolP15ClassLoaderDataRK13ClassLoadInfoP10JavaThread",
	parser:             "_ZN15ClassFileParser21create_instance_klassEbRK17ClassInstanceInfoP10JavaThread",
	dictionary:         "_ZN16SystemDictionary17update_dictionaryEP10JavaThreadP13InstanceKlassP15ClassLoaderData",
	dictionaryAdd:      "_ZN10Dictionary9add_klassEP10JavaThreadP6SymbolP13InstanceKlass",
}}

type nativeJDKLibraries struct {
	profile               nativeJDKBinaryProfile
	jvm, java, zip, image *mappedJDKLibrary
}

func (libs *nativeJDKLibraries) close() error {
	if libs == nil {
		return nil
	}
	return errors.Join(libs.image.close(), libs.zip.close(), libs.java.close(), libs.jvm.close())
}

func requireNativeSymbols(file *os.File, names ...string) error {
	if file == nil {
		return errors.New("Java native library inode is not pinned")
	}
	parsed, err := telf.NewSafeELFFile(file)
	if err != nil {
		return err
	}
	var machine elf.Machine
	switch runtime.GOARCH {
	case "amd64":
		machine = elf.EM_X86_64
	case "arm64":
		machine = elf.EM_AARCH64
	default:
		return fmt.Errorf("Java native source profile has no supported ELF machine for %s", runtime.GOARCH)
	}
	if parsed.Class != elf.ELFCLASS64 || parsed.Data != elf.ELFDATA2LSB ||
		parsed.Machine != machine {
		return fmt.Errorf("Java native source profile requires a %s ELF", runtime.GOARCH)
	}
	symbols, err := parsed.Symbols()
	if err != nil && !errors.Is(err, elf.ErrNoSymbols) {
		return err
	}
	dynamic, err := parsed.DynamicSymbols()
	if err != nil && !errors.Is(err, elf.ErrNoSymbols) {
		return err
	}
	for _, name := range names {
		var address, size uint64
		for _, symbol := range append(symbols, dynamic...) {
			if symbol.Name != name || elf.ST_TYPE(symbol.Info) != elf.STT_FUNC {
				continue
			}
			if symbol.Value == 0 || symbol.Size == 0 ||
				(address != 0 && (address != symbol.Value || size != symbol.Size)) {
				return fmt.Errorf("ambiguous Java native symbol %q", name)
			}
			address, size = symbol.Value, symbol.Size
		}
		if address == 0 {
			return fmt.Errorf("missing Java native symbol %q", name)
		}
	}
	return nil
}

func (libs *nativeJDKLibraries) validateSymbols() error {
	if libs == nil || libs.jvm == nil || libs.java == nil || libs.zip == nil || libs.image == nil {
		return errors.New("incomplete Java native library set")
	}
	p := libs.profile
	if err := requireNativeSymbols(libs.jvm.file, p.jvmDefine,
		p.jvmArrayCopy, p.jniSetBytes, p.jniGetBytes, p.jniGetCritical,
		p.jniReleaseCritical, p.factory, p.parser, p.dictionary,
		p.dictionaryAdd,
		p.imageLoad, p.imageOpen); err != nil {
		return fmt.Errorf("libjvm source profile: %w", err)
	}
	if err := requireNativeSymbols(libs.java.file, p.javaRead, p.fisRead,
		p.classDefine); err != nil {
		return fmt.Errorf("libjava source profile: %w", err)
	}
	if err := requireNativeSymbols(libs.zip.file, p.zipInflate); err != nil {
		return fmt.Errorf("libzip source profile: %w", err)
	}
	if err := requireNativeSymbols(libs.image.file,
		p.imageResource, p.imageRead); err != nil {
		return fmt.Errorf("libjimage source profile: %w", err)
	}
	return nil
}

// openNativeJDKLibraries pins the exact binaries from the target JVM's mount
// namespace before it leaves Agent_OnLoad. Lazy libjava/libzip loads are safe:
// an uprobe on the pinned inode simply never fires if another inode loads.
func openNativeJDKLibraries(pid uint32, startTicks, execKtime uint64) (*nativeJDKLibraries, error) {
	var last error
	for _, profile := range nativeJDKBinaryProfiles {
		jvm, err := openMappedJDKLibrary(pid, startTicks, execKtime,
			"libjvm.so", profile.jvmBuildID)
		if err != nil {
			last = err
			continue
		}
		java, err := openJDKSiblingLibrary(pid, startTicks, execKtime,
			jvm, "libjava.so", profile.javaBuildID)
		if err != nil {
			_ = jvm.close()
			return nil, err
		}
		zip, err := openJDKSiblingLibrary(pid, startTicks, execKtime,
			jvm, "libzip.so", profile.zipBuildID)
		if err != nil {
			_ = java.close()
			_ = jvm.close()
			return nil, err
		}
		image, err := openJDKSiblingLibrary(pid, startTicks, execKtime,
			jvm, "libjimage.so", profile.imageBuildID)
		if err != nil {
			_ = zip.close()
			_ = java.close()
			_ = jvm.close()
			return nil, err
		}
		libs := &nativeJDKLibraries{profile: profile,
			jvm: jvm, java: java, zip: zip, image: image}
		if err := libs.validateSymbols(); err != nil {
			_ = libs.close()
			return nil, err
		}
		return libs, nil
	}
	return nil, fmt.Errorf("no verified native JDK source profile: %w", last)
}
