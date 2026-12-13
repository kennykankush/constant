## Conclusion

Remove the caller retry. The transport handles retries.

## Diagnostic

Measure attempts for one transport call before setting the caller budget.
If ownership is unknown, ask for the contract and leave the caller unchanged.
