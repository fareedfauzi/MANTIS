# OpenDir Hunt

OpenDir Hunt shows open web directories that threat intelligence or a provider connects with attacks. It lists file names and context. It does not download files.

![OpenDir Hunt](../screenshots/investigation/opendir-hunt.png)

## How to use

1. Open **Investigation > C2 & Infrastructure > OpenDir Hunt**.
2. Open a record in **Directories**. **Brief** says what was observed, what sources report, and what is open.
3. Read **Artifacts**, **Intelligence** and **Timeline**. **Compare** shows what changed between two checks.
4. Record your view with **Review**, mark the directory with **Bookmark**, or choose **Add to Case**.

To search for more, choose **New Hunt**:

| Kind | What it does |
| --- | --- |
| Name on a listing page | Searches FOFA, ZoomEye, Shodan or Censys for a file or folder name |
| Listing patterns | Uses built-in patterns, or your own text in the syntax of the provider |
| Direct check | Reads the listing of one address after you confirm it. The server sees the address of MANTIS |

The dialog shows the highest number of requests before you start.

## Requirements

New hunts need a key for FOFA, ZoomEye, Shodan or Censys. Censys also needs an organization ID (`CENSYS_ORG_ID`). On a Team Server, direct checks are for administrators.

## Understanding the results

| Group | Rule |
| --- | --- |
| Threat-related | A curated incident, an indicator of an article, a current C2 or tool result, or a malicious label of Shodan or Censys |
| Unverified associations | A similar name, a dual-use tool, an older result, or your own mark |
| Review area | No connection to a threat, software mirrors and false positives |

A file name alone never makes a directory threat-related. "Unknown" under Artifacts means that no listing was read, not that the directory is empty. Private files such as keys and backups are shown without an address.

## Evidence Collection

Evidence Collection keeps files that you already hold, with hashes, origin and history. It downloads nothing from open directories.

![Evidence Collection](../screenshots/investigation/evidence-collection.png)

1. Choose **Approve Folder** and select a local folder or mounted share. On a Team Server an administrator does this. Uploads need no approved folder.
2. Choose **New Collection**, then the source and the mode.
3. Check the limits, select a case if you want, confirm the scope and start.
4. Mark each file as evidence or confirmed malware. New files start as "unknown".
5. Use the file menu for static facts, an encrypted ZIP (password `infected`), or to hand the file to the Malware Repository or Malware Analysis.
6. **Verify Integrity** checks the stored files against their hashes. **Export Manifest** writes the list of files.

![New Collection](../screenshots/investigation/evidence-collection-new.jpg)

| Mode | What it does |
| --- | --- |
| Selected files | Copies the files you mark |
| Entire folder | Copies a folder with its subfolders |
| Metadata only | Lists names, sizes and dates |
| Automatic collection | Looks through the folder once and copies new or changed files |

| Message | What to do |
| --- | --- |
| A whole drive or home folder is too wide | Approve a smaller folder |
| Links are not followed | Copy the real file into the folder |
| The size limit is reached | Raise the limit, or start a second collection |
| The stored file is missing | Security software may have removed it. Restore it and collect it again |

Only you see your collections. A collection that a case uses cannot be deleted.
