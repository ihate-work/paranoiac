# workload-agent

The cli program, run inside or aside a workload, register itself to api server, in behavior of a

## `paranoiac install`

- install the bin itself to dest dir,  deafult ~/.local/bin
- upgrade (replaceing an older version) should work by default (old version get renamed with a .VERSION+RENAME_TIMPSTAMP suffix, and chmod -x. paranoiac install prompt user to remove old versions, but never remove them in person)
  - to realize this, a text-extractable metadata should exist in the py file of each version. only the meta (user 's local modifications, if exists, get preserved unknowningly during the install)
  - as an exception byte-identical overwrite don't happen (installing the same version is ideomptent)
  - do not overwrite unknown bin (unrecognizable version) unless `--overwrite`
- paranoiac install don't . user is responsible to get the install dest dir in $PATH
  - but paranoiac can 

## `paranoiac register`

Register itself to the api server, as a workload identity

## `paranoiac status`

also works like `doctor` in some other applciation, print the config in effect, warn user about possible issues

## `paranoiac alias`

Manage aliases 

operations

```
paranoiac alias # list configured alias, print the instuructions to get the aliase to work (we can print one liners to help the config, but user must execute them conciously)
paranoiac alias --install-all # install all known
paranoiac alias --install NAME # install 1 alias
```

## `paranoiac git-cred`

alias: `paranoiac-git-cred`

the git helper

## `paranoiac gh`

alias: `gh`

1. find the non-paranoiac gh bin ("real gh") by traversing $PATH
  - fail and exit if the real gh cannot be located
2. ensure `GH_TOKEN`
3. exec (3) the rela gh

## How aliases work

Aliases, or the other bin names of the paranoiac , have 2 types

### type 1: as standalone program

like `paranoiac-git-cred`

### type 2: as a chain loader of other program

like `gh`

Now it's only gh. in future there may be tofu, terraform, ssh, and more.

## Others

- When installing Existing symlink of paranoiac (dangli ) itself is overwritten
  - Except non Otherwise don't get overwritten

- convention over examination OR configuration, rely on and expose minimal knowledge required to work
  - e.g. we don't care about the real gh bin , as long as the non-paranoiac gh repoonds to `gh --version`, we use it. 
- Only use python stdlib 
- o11y: debug/info/warn/error using python std logger
