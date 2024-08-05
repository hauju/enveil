// MongoDB Playground
// Use Ctrl+Space inside a snippet or a string literal to trigger completions.

// The current database to use.
use('oxconf');

// Create a new document in the collection.
db.getCollection('people').aggregate([
    {
        $match: {
          // Assuming we're looking for a specific person, e.g., by name
          name: "Erin"
        }
      },
      {
        $lookup: {
          from: "places",
          let: { place_ids: { $map: { input: "$places_ids", as: "id", in: { $toObjectId: "$$id" } } } },
          pipeline: [
            {
              $match: {
                $expr: { $in: ["$_id", "$$place_ids"] }
              }
            },
            {
              $project: {
                _id: 0,
                name: 1,
                url: 1
              }
            }
          ],
          as: "places"
        }
      },
      {
        $project: {
          _id: 0,
          places: 1
        }
      },
      {
        $unwind: "$places"
      },
      {
        $replaceRoot: { newRoot: "$places" }
      }
    ])