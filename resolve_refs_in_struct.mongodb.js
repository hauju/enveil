// MongoDB Playground
// Use Ctrl+Space inside a snippet or a string literal to trigger completions.

// The current database to use.
use('oxconf');

db.getCollection('people').aggregate([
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
          name: 1,
          url: 1,
          places: 1
        }
      }
    ])