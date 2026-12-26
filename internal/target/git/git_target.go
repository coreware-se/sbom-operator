package git

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/anchore/stereoscope/pkg/image"
	"github.com/ckotzbauer/libk8soci/pkg/git"
	libk8s "github.com/ckotzbauer/libk8soci/pkg/oci"
	"github.com/ckotzbauer/sbom-operator/internal"
	"github.com/ckotzbauer/sbom-operator/internal/syft"
	"github.com/ckotzbauer/sbom-operator/internal/target"
	"github.com/sirupsen/logrus"
)

type GitTarget struct {
	workingTree string
	workPath    string
	repository  string
	branch      string
	gitAccount  git.GitAccount
	sbomFormat  string
}

func NewGitTarget(workingTree, path, repo, branch, name, email, token, userName, password, githubAppID, githubAppInstallationID, githubAppPrivateKey, format string) *GitTarget {
	gitAccount := git.New(name, email, token, userName, password, githubAppID, githubAppInstallationID, githubAppPrivateKey)

	return &GitTarget{
		workingTree: workingTree,
		workPath:    path,
		repository:  repo,
		branch:      branch,
		sbomFormat:  format,
		gitAccount:  gitAccount,
	}
}

func (g *GitTarget) ValidateConfig() error {
	if g.workingTree == "" {
		return fmt.Errorf("%s is empty", internal.ConfigKeyGitWorkingTree)
	}

	if g.repository == "" {
		return fmt.Errorf("%s is empty", internal.ConfigKeyGitRepository)
	}

	if g.branch == "" {
		return fmt.Errorf("%s is empty", internal.ConfigKeyGitBranch)
	}

	if g.gitAccount.Name == "" {
		return fmt.Errorf("%s is empty", internal.ConfigKeyGitAuthorName)
	}

	if g.gitAccount.Email == "" {
		return fmt.Errorf("%s is empty", internal.ConfigKeyGitAuthorEmail)
	}

	return nil
}

func (g *GitTarget) Initialize() error {
	return g.gitAccount.PrepareRepository(g.repository, g.workingTree, g.branch)
}

func (g *GitTarget) ProcessSbom(ctx context.Context, tctx *target.TargetContext) error {
	imageID := tctx.Image.ImageID
	filePath, err := g.imagePlatformFilePath(imageID, tctx.Platform)
	if err != nil {
		return err
	}

	dir := filepath.Dir(filePath)
	/* #nosec */
	err = os.MkdirAll(dir, 0777)
	if err != nil {
		logrus.WithError(err).Error("Directory could not be created")
		return err
	}

	/* #nosec */
	err = os.WriteFile(filePath, []byte(tctx.Attestation.Sbom), 0640)
	if err != nil {
		logrus.WithError(err).Error("SBOM could not be saved")
		return err
	}

	return g.gitAccount.CommitAll(g.workingTree, fmt.Sprintf("Created new SBOM for image %s", imageID))
}

func (g *GitTarget) LoadImages(ctx context.Context) ([]*target.TargetImage, error) {
	ignoreDirs := []string{".git"}
	fileName := syft.GetFileName(g.sbomFormat)
	basePath := filepath.Join(g.workingTree, g.workPath)
	images := make([]*target.TargetImage, 0)

	err := filepath.Walk(basePath, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			logrus.WithError(err).Errorf("An error occurred while processing %s", p)
			return err
		}

		if info.IsDir() {
			dir := filepath.Base(p)
			for _, d := range ignoreDirs {
				if d == dir {
					return filepath.SkipDir
				}
			}
		}

		if filepath.Base(p) == fileName {
			sbomPath, _ := filepath.Rel(basePath, p)
			s := filepath.ToSlash(filepath.Dir(sbomPath))
			sep := strings.LastIndex(s, "/_platform/")
			if sep < 0 {
				return nil
			}
			id, platform := s[:sep], s[sep+len("/_platform/"):]
			parsed, err := image.NewPlatform(platform)
			if err != nil || parsed.String() != platform {
				return fmt.Errorf("invalid platform in SBOM path %q", p)
			}
			images = append(images, &target.TargetImage{RegistryImage: &libk8s.RegistryImage{ImageID: strings.Replace(id, "/sha256_", "@sha256:", 1)}, Platform: platform})
		}

		return nil
	})

	if err != nil {
		logrus.WithError(err).Error("Could not list all SBOMs")
		return nil, err
	}

	return images, nil
}

func (g *GitTarget) Remove(ctx context.Context, images []*target.TargetImage) error {
	logrus.Debug("Start to remove old SBOMs")
	sbomFiles, err := g.mapToFiles(images)
	if err != nil {
		return err
	}

	for _, f := range sbomFiles {
		rel, _ := filepath.Rel(g.workingTree, f)
		dir := filepath.Dir(rel)
		err := g.gitAccount.Remove(g.workingTree, dir)
		if err != nil {
			logrus.WithError(err).Errorf("File could not be deleted %s", f)
		} else {
			logrus.Debugf("Deleted old SBOM: %s", f)
		}
	}

	err = g.gitAccount.CommitAndPush(g.workingTree, "Deleted old SBOMs")
	if err != nil {
		logrus.WithError(err).Error("Could not commit SBOM removal to git")
		return err
	}

	return nil
}

func (g *GitTarget) mapToFiles(allImages []*target.TargetImage) ([]string, error) {
	paths := []string{}
	for _, img := range allImages {
		if img.Platform == "" {
			return nil, fmt.Errorf("cannot remove legacy SBOM without a platform")
		}
		file, err := g.imagePlatformFilePath(img.ImageID, img.Platform)
		if err != nil {
			return nil, err
		}
		paths = append(paths, file)
	}

	return paths, nil
}

func (g *GitTarget) imagePlatformFilePath(id, platform string) (string, error) {
	base := g.ImageIDToFilePath(id)
	if platform == "" {
		return base, nil
	}
	parsed, err := image.NewPlatform(platform)
	if err != nil || parsed.String() != platform {
		return "", fmt.Errorf("invalid platform %q", platform)
	}
	return filepath.Join(filepath.Dir(base), "_platform", filepath.FromSlash(platform), filepath.Base(base)), nil
}

func (g *GitTarget) ImageIDToFilePath(id string) string {
	fileName := syft.GetFileName(g.sbomFormat)
	filePath := strings.ReplaceAll(id, "@", "/")
	return strings.ReplaceAll(path.Join(g.workingTree, g.workPath, filePath, fileName), ":", "_")
}

func (g *GitTarget) IsNamespaceAware() bool {
	return false
}
