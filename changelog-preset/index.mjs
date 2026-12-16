import createAngularPreset from 'conventional-changelog-angular'
import {
  compareUrl,
  each,
  heading,
  link,
  list,
  newline,
  segments,
  words
} from '@conventional-changelog/template'

// Subject of a dependabot commit eg.
// "fix(deps): bump click from 8.4.2 to 8.5.0 (#19)"
const BUMP_PATTERN = /^fix\(deps\): bump (\S+) from (\S+) to (\S+?)(?: \(#\d+\))?$/

function groupDependencyUpdates(group, ageByHash) {
  const remaining = []
  const bumpsByName = new Map()

  for (const commit of group.commits) {
    const match = commit.scope === 'deps' ? BUMP_PATTERN.exec(commit.header ?? '') : null
    if (!match) {
      remaining.push(commit)
      continue
    }
    const [, name, from, to] = match
    if (!bumpsByName.has(name)) bumpsByName.set(name, [])
    bumpsByName.get(name).push({ from, to, age: ageByHash.get(commit.hash) })
  }

  const dependencyUpdates = [...bumpsByName.entries()]
    .map(([name, bumps]) => {
      bumps.sort((a, b) => b.age - a.age)
      return { name, from: bumps[0].from, to: bumps[bumps.length - 1].to }
    })
    // If the chain ends with the start version, nothing has changed.
    .filter((update) => update.from !== update.to)
    .sort((a, b) => a.name.localeCompare(b.name))

  return { ...group, commits: remaining, dependencyUpdates }
}

function headerPartial(context) {
  const { linkCompare, version, title, date } = context
  const versionText = linkCompare ? link(version, compareUrl(context)) : version

  return heading(2, words(versionText, title && `"${title}"`, date && `(${date})`))
}

function dependencyUpdatesPartial(dependencyUpdates) {
  return segments(
    dependencyUpdates?.length > 0 && heading(4, 'Dependency Updates'),
    list(dependencyUpdates, (update) => `bump ${update.name} from ${update.from} to ${update.to}`)
  )
}

function template(context) {
  const { preamblePartial, commitPartial, footerPartial, commitGroups } = context

  return segments(
    headerPartial(context),
    preamblePartial(context),
    each(
      commitGroups,
      (group) =>
        segments(
          group.title && heading(3, group.title),
          list(group.commits, (commit) => commitPartial(context, commit)),
          dependencyUpdatesPartial(group.dependencyUpdates)
        ),
      newline(2)
    ),
    footerPartial(context)
  )
}

export default async function createPreset() {
  const preset = await createAngularPreset()

  return {
    ...preset,
    writer: {
      ...preset.writer,
      template,
      headerPartial,
      finalizeContext: (context, options, filteredCommits, keyCommit, commits) => {
        const ageByHash = new Map(commits.map((commit, index) => [commit.hash, index]))
        return {
          ...context,
          commitGroups: context.commitGroups
            .map((group) =>
              group.title === 'Bug Fixes' ? groupDependencyUpdates(group, ageByHash) : group
            )
            // A group without entries, does not get mentioned in the changelog
            .filter((group) => group.commits.length > 0 || group.dependencyUpdates?.length > 0)
        }
      }
    }
  }
}
